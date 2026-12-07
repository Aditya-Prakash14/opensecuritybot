import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { findingFingerprint, severityToLevel, toSarif } from "../src/sarif.js";
import type { Finding, TriageResult } from "../src/types.js";

const RESULT: TriageResult = {
  findingId: "F-1",
  triage: {
    isLikelyTruePositive: true,
    reasoning: "reachable and unauthenticated",
    adjustedSeverity: "high",
    owaspCategory: "A01:2021",
  },
  explanation: "The admin panel is reachable without authentication.",
  remediation: { summary: "Require authentication", steps: ["Put the panel behind SSO"], references: [] },
  confidence: "high",
  flaggedForManualReview: false,
};

const PROVENANCE = {
  tool: "opensecuritybot 0.5.2",
  model: "stub",
  endpoint: "127.0.0.1",
  promptSha256: "abc123",
  generatedAt: "2026-12-07T00:00:00.000Z",
};

test("sarif: severity mapping follows the SARIF level contract", () => {
  assert.equal(severityToLevel("critical"), "error");
  assert.equal(severityToLevel("HIGH"), "error");
  assert.equal(severityToLevel("medium"), "warning");
  assert.equal(severityToLevel("low"), "note");
  assert.equal(severityToLevel("info"), "note");
  assert.equal(severityToLevel(undefined), "note");
});

test("sarif: export carries rules, triage properties, locations and stable fingerprints", () => {
  const findings: Finding[] = [
    {
      id: "F-1",
      target: "https://app.example.com/admin",
      title: "Exposed admin",
      severity: "medium",
      tool: "nuclei",
      template_id: "exposed-panel",
    },
    {
      id: "F-2",
      target: "https://app.example.com/login",
      title: "Missing headers",
      severity: "low",
      tool: "nuclei",
      template_id: "headers",
    },
    {
      id: "F-3",
      target: "/repo/src/a.ts",
      title: "SQL injection",
      severity: "critical",
      tool: "code-audit",
      raw: { file: "src/a.ts", line: 42 },
    },
    { id: "F-4", target: "10.10.0.55:6379", title: "Redis reachable", severity: "high", tool: "nmap" },
  ];
  const sarif = toSarif(findings, [RESULT], PROVENANCE, { failures: ["F-9: timeout"] });
  const run = sarif.runs[0]!;

  assert.equal(sarif.version, "2.1.0");
  assert.match(sarif.$schema, /sarif-schema-2\.1\.0\.json$/);
  assert.equal(run.tool.driver.name, "opensecuritybot");
  assert.equal(run.tool.driver.semanticVersion, "0.5.2");
  assert.deepEqual(
    run.tool.driver.rules.map((r) => r.id),
    ["exposed-panel", "headers", "code-audit", "nmap"],
  );
  assert.equal(run.results.length, 4);
  assert.equal(run.results[0]!.level, "error", "triage adjusted severity wins over the scanner severity");
  assert.equal(run.results[1]!.level, "note");
  assert.deepEqual(run.results[0]!.properties, {
    target: "https://app.example.com/admin",
    findingId: "F-1",
    severity: "medium",
    tool: "nuclei",
    triageVerdict: "true-positive",
    confidence: "high",
    adjustedSeverity: "high",
    owaspCategory: "A01:2021",
    flaggedForManualReview: false,
  });
  assert.ok(run.results[0]!.locations[0]!.logicalLocations);
  const uriOf = (i: number): string =>
    (run.results[i]!.locations[0]!.physicalLocation as { artifactLocation: { uri: string } }).artifactLocation.uri;
  assert.equal(uriOf(0), "app.example.com/admin", "code scanning needs a repo-relative path, not the https URL");
  assert.equal(uriOf(1), "app.example.com/login");
  assert.equal(uriOf(3), "10.10.0.55", "host:port targets anchor on the bare host");
  assert.equal(uriOf(2), "src/a.ts");
  assert.equal((run.results[2]!.locations[0]!.physicalLocation as { region: { startLine: number } }).region.startLine, 42);
  assert.equal(run.invocations[0]!.executionSuccessful, false);
  assert.match(run.invocations[0]!.toolExecutionNotifications[0]!.message.text, /F-9/);
  assert.match(run.results[0]!.partialFingerprints["vaptFindingSignature/v1"]!, /^[0-9a-f]{32}$/);

  const again = toSarif(findings, [RESULT], PROVENANCE);
  assert.deepEqual(again.runs[0]!.results[0]!.partialFingerprints, run.results[0]!.partialFingerprints);
  assert.notEqual(findingFingerprint(findings[0]!), findingFingerprint(findings[1]!));
});

test("sarif: CLI triage --sarif and report --sarif emit only the SARIF log on stdout", {
  skip: process.platform === "win32",
}, async (t) => {
  const server = await stubLlm();
  t.after(() => server.close());
  const port = (server.address() as { port: number }).port;
  const dir = mkdtempSync(join(tmpdir(), "vapt-sarif-"));
  writeFileSync(join(dir, "scope.json"), JSON.stringify({ engagement: "SARIF test", targets: ["*.example.com"] }));
  writeFileSync(
    join(dir, "findings.json"),
    JSON.stringify([{ id: "F-1", target: "https://app.example.com/admin", title: "Exposed admin", severity: "medium" }]),
  );
  const env = {
    ...process.env,
    VAPT_CONFIG_DIR: join(dir, "config"),
    VAPT_LLM_BASE_URL: `http://127.0.0.1:${port}/v1`,
    VAPT_LLM_MODEL: "stub",
    VAPT_LLM_API_KEY: "",
    VAPT_KEV: "0",
    VAPT_NVD_MAX: "0",
  };

  const triage = await runCli(
    ["triage", "-f", join(dir, "findings.json"), "-s", join(dir, "scope.json"), "-o", join(dir, "report"), "--sarif"],
    env,
  );
  assert.equal(triage.code, 0, triage.stderr);
  const sarif = JSON.parse(triage.stdout);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results[0].properties.adjustedSeverity, "high");
  assert.ok(!triage.stdout.includes("<h1>"), "no markdown on stdout");

  const report = await runCli(
    ["report", "-f", join(dir, "findings.json"), "-s", join(dir, "scope.json"), "-o", join(dir, "report"), "--sarif", "-q"],
    env,
  );
  assert.equal(report.code, 0, report.stderr);
  const reported = JSON.parse(report.stdout);
  assert.equal(reported.version, "2.1.0");
  assert.equal(reported.runs[0].results.length, 1);

  const conflict = await runCli(
    ["triage", "-f", join(dir, "findings.json"), "-s", join(dir, "scope.json"), "-o", join(dir, "report"), "--sarif", "--json"],
    env,
  );
  assert.equal(conflict.code, 1);
  assert.match(conflict.stderr, /choose one of --json or --sarif/);
});

function stubLlm(): Promise<Server> {
  const server = createServer(async (req, res) => {
    for await (const _chunk of req) {
      /* drain the request body */
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(RESULT) }, finish_reason: "stop" }] }));
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

function runCli(args: string[], env: NodeJS.ProcessEnv): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", "tsx", "src/cli.ts", ...args], { cwd: process.cwd(), env });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}
