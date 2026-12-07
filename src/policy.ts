import { severityRank } from "./findings.js";
import type { Finding, TriageResult } from "./types.js";

/**
 * CI policy gate. Evaluates what the run already produced and leaves the decision to the
 * caller: exit `2` on a violation, `1` on a processing failure, `0` otherwise.
 */

export const EXIT_POLICY = 2;

/** `--fail-on` accepts the same severity words as findings; anything else is a usage error, not a silent pass. */
export function policyThreshold(value: string): number {
  const rank = severityRank(value);
  if (rank < 0) throw new Error(`unknown severity "${value}" — use critical, high, medium, low or info`);
  return rank;
}

/**
 * Findings at or above the threshold. The triage-adjusted severity wins when a result
 * exists, so a triaged false-positive downgrade is respected; untriaged findings fall back
 * to the scanner severity. `results` may be empty (diff has no triage pass).
 */
export function failOnViolations(findings: Finding[], results: TriageResult[], failOn: string): string[] {
  const threshold = policyThreshold(failOn);
  const adjusted = new Map(results.map((r) => [r.findingId, r.triage.adjustedSeverity]));
  return findings
    .map((f) => ({ id: f.id, severity: adjusted.get(f.id) ?? f.severity }))
    .filter((entry) => severityRank(entry.severity) >= threshold)
    .map((entry) => `${entry.id} (${entry.severity ?? "unknown"})`);
}

/** Findings whose triage cited something the deterministic verify step could not confirm. */
export function unverifiedViolations(results: TriageResult[]): string[] {
  return results.filter((r) => r.flaggedForManualReview).map((r) => r.findingId);
}
