// Triage accuracy against labeled findings: `npm run eval [-- path/to/labeled.json]`.
// Uses the configured model (vapt setup / VAPT_LLM_*). Each item costs one or two LLM calls.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { severityRank } from "./findings.js";
import { triageFindingJson } from "./triage.js";
import type { Finding, Severity } from "./types.js";

interface Labeled {
  note?: string;
  finding: Finding;
  expected: { isLikelyTruePositive: boolean; severity: Severity };
}

export interface EvalArgs {
  path: string;
  minVerdict: number; // percent, 0 disables
  minSeverity: number; // percent within ±1, 0 disables
}

/** CLI form: `[path] [--min-verdict <pct>] [--min-severity <pct>]` — anything else is an error. */
export function parseEvalArgs(args: string[]): EvalArgs {
  const parsed: EvalArgs = { path: "examples/eval/labeled.json", minVerdict: 0, minSeverity: 0 };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--min-verdict" || arg === "--min-severity") {
      const value = Number(args[++i]);
      if (!Number.isFinite(value) || value < 0 || value > 100) throw new Error(`${arg} needs a percentage (0-100)`);
      if (arg === "--min-verdict") parsed.minVerdict = value;
      else parsed.minSeverity = value;
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown eval flag "${arg}"`);
    } else {
      parsed.path = arg;
    }
  }
  return parsed;
}

/** Failing threshold descriptions for the job to act on; [] means the run is within budget. */
export function belowThreshold(
  stats: { n: number; verdicts: number; nearSeverities: number },
  min: { minVerdict: number; minSeverity: number },
): string[] {
  if (stats.n === 0) return ["no labeled items"];
  const out: string[] = [];
  const pct = (k: number): number => (k / stats.n) * 100;
  if (min.minVerdict > 0 && pct(stats.verdicts) < min.minVerdict) {
    out.push(`verdict agreement ${pct(stats.verdicts).toFixed(1)}% < ${min.minVerdict}%`);
  }
  if (min.minSeverity > 0 && pct(stats.nearSeverities) < min.minSeverity) {
    out.push(`severity within ±1 ${pct(stats.nearSeverities).toFixed(1)}% < ${min.minSeverity}%`);
  }
  return out;
}

/** Run the eval; exported for tests, the CLI entry point stays at the bottom. */
export async function runEval(args: EvalArgs, log: (line: string) => void = console.log): Promise<number> {
  const items = JSON.parse(readFileSync(args.path, "utf8")) as Labeled[];
  // Scope is every labeled target: the eval measures triage, not scope filtering.
  const scope = { engagement: "eval", targets: items.map((i) => i.finding.target) };

  let verdicts = 0;
  let severities = 0;
  let nearSeverities = 0;
  let failed = 0;
  for (const item of items) {
    const { id } = item.finding;
    try {
      const r = await triageFindingJson(item.finding, { scope, cache: new Map() });
      const okVerdict = r.triage.isLikelyTruePositive === item.expected.isLikelyTruePositive;
      const diff = Math.abs(severityRank(r.triage.adjustedSeverity) - severityRank(item.expected.severity));
      verdicts += okVerdict ? 1 : 0;
      severities += diff === 0 ? 1 : 0;
      nearSeverities += diff <= 1 ? 1 : 0;
      log(
        `${okVerdict ? "✓" : "✗"} ${id}  verdict ${r.triage.isLikelyTruePositive ? "TP" : "FP"} (want ${item.expected.isLikelyTruePositive ? "TP" : "FP"})  severity ${r.triage.adjustedSeverity} (want ${item.expected.severity})${item.note ? `  — ${item.note}` : ""}`,
      );
    } catch (e) {
      failed++;
      log(`! ${id}  error: ${(e as Error).message}`);
    }
  }

  const n = items.length;
  const pct = (k: number): string => `${k}/${n} (${Math.round((k / n) * 100)}%)`;
  log(`\nverdict agreement   ${pct(verdicts)}`);
  log(`severity exact      ${pct(severities)}`);
  log(`severity within ±1  ${pct(nearSeverities)}`);
  if (failed) log(`errors              ${failed}`);

  const violations = belowThreshold({ n, verdicts, nearSeverities }, args);
  if (violations.length > 0) {
    for (const v of violations) log(`below threshold:    ${v}`);
    return 1;
  }
  if (failed > 0) return 1;
  return 0;
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const args = parseEvalArgs(process.argv.slice(2));
  process.exitCode = await runEval(args);
}
