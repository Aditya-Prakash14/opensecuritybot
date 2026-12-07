import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { COMPLETION_SHELLS, completionScript } from "../src/completions.js";

function cli(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, ["--import", "tsx", "src/cli.ts", ...args], { cwd: process.cwd(), encoding: "utf8" });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

test("completions: every shell script covers every command and its key flags", () => {
  for (const shell of COMPLETION_SHELLS) {
    const script = completionScript(shell);
    assert.ok(script, `${shell} produces a script`);
    for (const cmd of ["setup", "init", "workspace", "triage", "report", "diff", "skills", "scan", "audit", "completions"]) {
      assert.match(script!, new RegExp(`\\b${cmd}\\b`), `${shell} completes ${cmd}`);
    }
    for (const flag of ["--findings", "--sarif", "--fail-on-new", "--ledger", "--chunk-bytes"]) {
      // fish completes long flags as `-l findings`, the other shells as the literal flag.
      const expected = shell === "fish" ? `-l ${flag.slice(2)}` : flag;
      assert.ok(script!.includes(expected), `${shell} completes ${flag}`);
    }
  }
  assert.equal(completionScript("powershell"), undefined);
});

test("completions cli: bash script on stdout, unknown shells fail", () => {
  const ok = cli(["completions", "bash"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /complete -F _vapt vapt/);

  const bad = cli(["completions", "powershell"]);
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /unknown shell "powershell"/);
});
