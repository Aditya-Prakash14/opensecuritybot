import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { failOnViolations, policyThreshold, unverifiedViolations } from "../src/policy.js";
import type { Finding, TriageResult } from "../src/types.js";

const TRIAGE: TriageResult = {
  findingId: "F-1",
  triage: { isLikelyTruePositive: true, reasoning: "reachable", adjustedSeverity: "high", owaspCategory: "A01:2021" },
  explanation: "Admin panel is reachable.",
  remediation: { summary: "Require authentication", steps: ["Put the panel behind SSO"], references: [] },
  confidence: "high",
  flaggedForManualReview: true,
};

const FINDINGS: Finding[] = [
  { id: "F-1", target: "https://app.example.com", severity: "critical" },
  { id: "F-2", target: "https://app.example.com/login", severity: "high" },
  { id: "F-3", target: "https://app.example.com/x", severity: "low" },
];

test("policy: triage-adjusted severity wins, untriaged fall back to scanner severity", () => {
  assert.deepEqual(failOnViolations(FINDINGS, [TRIAGE], "high"), ["F-1 (high)", "F-2 (high)"], "the triage-adjusted severity is used");
  assert.deepEqual(
    failOnViolations(FINDINGS, [{ ...TRIAGE, triage: { ...TRIAGE.triage, adjustedSeverity: "medium" } }], "high"),
    ["F-2 (high)"],
    "a triage downgrade is respected",
  );
  assert.deepEqual(failOnViolations(FINDINGS, [], "high"), ["F-1 (critical)", "F-2 (high)"]);
  assert.deepEqual(failOnViolations(FINDINGS, [], "critical"), ["F-1 (critical)"]);
  assert.deepEqual(failOnViolations(FINDINGS, [], "low"), ["F-1 (critical)", "F-2 (high)", "F-3 (low)"]);
  assert.deepEqual(failOnViolations([], [], "info"), []);
  assert.equal(policyThreshold("High"), 3);
  assert.throws(() => policyThreshold("severe"), /unknown severity "severe"/);
  assert.deepEqual(unverifiedViolations([TRIAGE, { ...TRIAGE, findingId: "F-2", flaggedForManualReview: false }]), ["F-1"]);
});

test("policy: vapt diff gates the current state and newly introduced findings", () => {
  const dir = mkdtempSync(join(tmpdir(), "vapt-policy-diff-"));
  const baseline = join(dir, "baseline.json");
  const current = join(dir, "current.json");
  writeFileSync(baseline, JSON.stringify([{ id: "A", target: "example.com", title: "Old", severity: "high" }]));
  writeFileSync(
    current,
    JSON.stringify([
      { id: "A", target: "example.com", title: "Old", severity: "medium" },
      { id: "B", target: "example.com", title: "New", severity: "high" },
    ]),
  );
  const args = ["diff", "-b", baseline, "-c", current, "--json"];
  const run = (...extra: string[]) => {
    const r = spawnSync(process.execPath, ["--import", "tsx", "src/cli.ts", ...args, ...extra], { cwd: process.cwd(), encoding: "utf8" });
    assert.equal(JSON.parse(r.stdout).new.length, 1, "stdout stays valid JSON under a violation");
    return r;
  };

  assert.equal(run().status, 0, "no flags, no gate");
  const newHigh = run("--fail-on-new", "high");
  assert.equal(newHigh.status, 2);
  assert.match(newHigh.stderr, /policy: fail-on-new high: B \(high\)/);
  assert.equal(run("--fail-on-new", "critical").status, 0);
  assert.equal(run("--fail-on", "medium").status, 2, "current findings include a medium and a high");
  assert.equal(run("--fail-on", "critical").status, 0);

  const clean = join(dir, "clean.json");
  writeFileSync(clean, JSON.stringify([{ id: "A", target: "example.com", title: "Old", severity: "medium" }]));
  const noNew = spawnSync(
    process.execPath,
    ["--import", "tsx", "src/cli.ts", "diff", "-b", baseline, "-c", clean, "--fail-on-new", "high", "--json"],
    { cwd: process.cwd(), encoding: "utf8" },
  );
  assert.equal(noNew.status, 0, "no new findings means no --fail-on-new violation");
  assert.equal(JSON.parse(noNew.stdout).new.length, 0);
});

test("policy: vapt triage and report exit 2 on findings at or above --fail-on", { skip: process.platform === "win32" }, async (t) => {
  const server = await stubLlm();
  t.after(() => server.close());
  const port = (server.address() as { port: number }).port;
  const dir = mkdtempSync(join(tmpdir(), "vapt-policy-cli-"));
  writeFileSync(join(dir, "scope.json"), JSON.stringify({ engagement: "policy", targets: ["*.example.com"] }));
  writeFileSync(
    join(dir, "findings.json"),
    JSON.stringify([{ id: "F-1", target: "https://app.example.com", title: "Exposed admin", severity: "medium" }]),
  );
  const env = {
    ...process.env,
    VAPT_LLM_BASE_URL: `http://127.0.0.1:${port}/v1`,
    VAPT_LLM_MODEL: "stub",
    VAPT_LLM_API_KEY: "",
    VAPT_KEV: "0",
    VAPT_NVD_MAX: "0",
  };
  const base = ["-f", join(dir, "findings.json"), "-s", join(dir, "scope.json"), "-o", join(dir, "report")];

  const high = await runCli(["triage", ...base, "--fail-on", "high"], env);
  assert.equal(high.code, 2, high.stderr);
  assert.match(high.stderr, /policy: fail-on high: F-1 \(high\)/);
  assert.match(high.stdout, /triage · F-1 · high/, "policy mode emits structured triage cards");

  const critical = await runCli(["triage", ...base, "--fail-on", "critical"], env);
  assert.equal(critical.code, 0, critical.stderr);

  const unverified = await runCli(["triage", ...base, "--fail-on-unverified"], env);
  assert.equal(unverified.code, 2, unverified.stderr);
  assert.match(unverified.stderr, /policy: fail-on-unverified: F-1/);

  const report = await runCli(["report", ...base, "--json", "--fail-on", "high", "-q"], env);
  assert.equal(report.code, 2, report.stderr);
  assert.match(report.stderr, /policy: fail-on high: F-1 \(high\)/);
  assert.ok(JSON.parse(report.stdout).markdown.includes("REPORT"));

  const invalid = await runCli(["triage", ...base, "--fail-on", "severe"], env);
  assert.equal(invalid.code, 1, "an unknown threshold is a usage error, not a silent pass");
  assert.match(invalid.stderr, /unknown severity "severe"/);
});

function stubLlm(): Promise<Server> {
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    const content = body.includes("Compose the full VAPT report") ? "REPORT" : JSON.stringify(TRIAGE);
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ choices: [{ message: { content }, finish_reason: "stop" }] }));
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
