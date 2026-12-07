import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { loadFindings } from "../src/findings.js";
import { fromSarif, isSarifLog } from "../src/sarif-import.js";
import { isInScope } from "../src/scope-guard.js";

const SEMGREP = {
  version: "2.1.0",
  $schema: "https://json.schemastore.org/sarif-2.1.0.json",
  runs: [
    {
      tool: {
        driver: {
          name: "Semgrep",
          rules: [
            {
              id: "js.eval",
              shortDescription: { text: "Unsanitized eval" },
              fullDescription: { text: "eval() reaches request input" },
              defaultConfiguration: { level: "warning" },
              properties: { tags: ["CWE-95", "CVE-2024-1234"] },
            },
          ],
        },
      },
      results: [
        {
          ruleId: "js.eval",
          level: "warning",
          message: { text: "User input reaches eval" },
          locations: [{ physicalLocation: { artifactLocation: { uri: "src/app.js" }, region: { startLine: 12 } } }],
          partialFingerprints: { primaryLocationLineHash: "abc123" },
        },
        {
          ruleId: "js.eval",
          level: "error",
          message: { text: "Second eval" },
          locations: [{ physicalLocation: { artifactLocation: { uri: "src/b.js" } } }],
          partialFingerprints: { primaryLocationLineHash: "abc123" },
        },
      ],
    },
  ],
};

test("sarif import: Semgrep routes map to normalized findings with stable ids", () => {
  assert.equal(isSarifLog(SEMGREP), true);
  assert.equal(isSarifLog({ version: "1.0", runs: [] }), false);
  assert.equal(isSarifLog([]), false);

  const findings = fromSarif(SEMGREP);
  assert.equal(findings.length, 2);
  const first = findings[0] as Record<string, any>;
  assert.equal(first.target, resolve(process.cwd(), "src/app.js"));
  assert.equal(first.title, "User input reaches eval");
  assert.equal(first.description, "eval() reaches request input");
  assert.equal(first.severity, "medium");
  assert.equal(first.tool, "Semgrep");
  assert.equal(first.template_id, "js.eval");
  assert.deepEqual(first.cve, ["CVE-2024-1234"]);
  assert.equal(first.raw.file, "src/app.js");
  assert.equal(first.raw.line, 12);
  assert.match(first.id, /^SARIF-[0-9a-f]{12}$/);
  assert.notEqual(findings[1]!.id, first.id, "duplicate scanner fingerprints still get unique ids");

  const again = fromSarif(SEMGREP);
  assert.equal((again[0] as Record<string, any>).id, first.id, "fingerprints keep ids stable across imports");
});

test("sarif import: CodeQL security-severity, file URLs and Trivy extensions", () => {
  const codeql = {
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "CodeQL", rules: [{ id: "js/sql-injection", properties: { "security-severity": "8.8" } }] } },
        results: [
          {
            ruleId: "js/sql-injection",
            level: "warning",
            message: { text: "This query depends on a user-supplied value." },
            locations: [
              { physicalLocation: { artifactLocation: { uri: pathToFileURL(resolve("src/db.js")).href }, region: { startLine: 3 } } },
            ],
          },
        ],
      },
    ],
  };
  const [codeqlFinding] = fromSarif(codeql) as Array<Record<string, any>>;
  assert.equal(codeqlFinding!.severity, "high", "CVSS score beats the coarse level");
  assert.equal(codeqlFinding!.target, resolve("src/db.js"));
  assert.equal(codeqlFinding!.raw.line, 3);

  const trivy = {
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: { name: "Trivy", rules: [] },
          extensions: [
            {
              name: "trivy",
              rules: [
                { id: "AVD-AWS-0086", shortDescription: { text: "Missing public access block" }, defaultConfiguration: { level: "error" } },
              ],
            },
          ],
        },
        results: [
          {
            ruleId: "AVD-AWS-0086",
            message: { text: "Bucket allows public access" },
            locations: [{ physicalLocation: { artifactLocation: { uri: "infra/s3.tf" }, region: { startLine: 1 } } }],
          },
          {
            ruleId: "ignored",
            kind: "pass",
            message: { text: "passing rule" },
            locations: [{ physicalLocation: { artifactLocation: { uri: "x" } } }],
          },
          { ruleId: "no-target", message: { text: "no location" } },
          {
            ruleId: "web",
            level: "error",
            message: { text: "Exposed admin" },
            locations: [{ logicalLocations: [{ fullyQualifiedName: "https://app.example.com/admin" }] }],
          },
        ],
      },
    ],
  };
  const trivyFindings = fromSarif(trivy) as Array<Record<string, any>>;
  assert.deepEqual(
    trivyFindings.map((f) => f.target),
    [resolve("infra/s3.tf"), "https://app.example.com/admin"],
    "pass results and results without a target are dropped",
  );
  assert.equal(trivyFindings[0]!.severity, "high", "rule extensions supply the default level");
  assert.equal(trivyFindings[0]!.title, "Bucket allows public access");
  assert.equal(trivyFindings[1]!.severity, "high");
});

test("sarif import: loadFindings auto-detects SARIF, resolves against a base dir, and scope-filters", () => {
  const dir = mkdtempSync(join(tmpdir(), "vapt-sarif-import-"));
  const file = join(dir, "semgrep.sarif");
  writeFileSync(file, JSON.stringify(SEMGREP));

  const { findings, skipped } = loadFindings(file);
  assert.equal(findings.length, 2);
  assert.equal(skipped.length, 0);
  assert.equal(findings[0]!.id, (fromSarif(SEMGREP)[0] as Record<string, any>).id);
  assert.equal(isInScope(findings[0]!.target, [resolve("src")]), true);
  assert.equal(isInScope(findings[0]!.target, ["example.com"]), false);

  assert.deepEqual(
    fromSarif(SEMGREP, { baseDir: "/repo" }).map((f: any) => f.target),
    [resolve("/repo", "src/app.js"), resolve("/repo", "src/b.js")],
  );
});

test("sarif import: a log with no usable results fails loudly instead of loading zero findings", () => {
  const dir = mkdtempSync(join(tmpdir(), "vapt-sarif-empty-"));
  const file = join(dir, "empty.sarif");
  writeFileSync(
    file,
    JSON.stringify({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "x" } }, results: [{ ruleId: "x", message: { text: "no location" } }] }],
    }),
  );
  assert.throws(() => loadFindings(file), /SARIF log has no results with a usable target/);
});

test("sarif import: vapt diff accepts a scanner SARIF log as current findings", () => {
  const dir = mkdtempSync(join(tmpdir(), "vapt-sarif-diff-"));
  const baseline = join(dir, "baseline.json");
  const current = join(dir, "semgrep.sarif");
  writeFileSync(
    baseline,
    JSON.stringify([
      {
        id: "F-1",
        target: resolve(process.cwd(), "src/app.js"),
        title: "User input reaches eval",
        cve: ["CVE-2024-1234"],
        severity: "low",
      },
    ]),
  );
  writeFileSync(current, JSON.stringify(SEMGREP));

  const r = spawnSync(process.execPath, ["--import", "tsx", "src/cli.ts", "diff", "-b", baseline, "-c", current, "--json"], {
    cwd: process.cwd(),
    encoding: "utf8",
  });
  assert.equal(r.status, 0, r.stderr);
  const diff = JSON.parse(r.stdout);
  assert.equal(diff.currentTotal, 2, "both SARIF results are imported");
  assert.equal(diff.persistent.length, 1);
  assert.equal(diff.persistent[0].severityDrift, "escalated");
  assert.equal(diff.new.length, 1);
});
