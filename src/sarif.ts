import { createHash } from "node:crypto";
import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { findingSignature, severityRank } from "./findings.js";
import { hostOf, isPathLike } from "./scope-guard.js";
import type { Finding, TriageResult } from "./types.js";

/**
 * SARIF 2.1.0 export. Consumers (GitHub code scanning, CI dashboards) get one result per
 * finding, the triage verdict as result properties, and a stable partial fingerprint so
 * re-uploads update an alert instead of opening a duplicate. Export only — importing SARIF
 * lives in findings.ts (loadFindings detects it).
 */

export interface SarifProvenance {
  tool: string;
  model: string;
  endpoint: string;
  promptSha256: string;
  generatedAt: string;
}

export interface SarifLog {
  version: "2.1.0";
  $schema: string;
  runs: SarifRun[];
}

interface SarifRun {
  tool: { driver: { name: string; informationUri: string; semanticVersion?: string; rules: SarifRule[] } };
  results: SarifResult[];
  invocations: SarifInvocation[];
  properties: Record<string, unknown>;
}

interface SarifRule {
  id: string;
  shortDescription: { text: string };
  defaultConfiguration: { level: "error" | "warning" | "note" };
  properties: Record<string, unknown>;
}

interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: "error" | "warning" | "note";
  message: { text: string };
  locations: Array<Record<string, unknown>>;
  partialFingerprints: Record<string, string>;
  properties: Record<string, unknown>;
}

interface SarifInvocation {
  executionSuccessful: boolean;
  toolExecutionNotifications: Array<{ level: "error"; message: { text: string } }>;
}

const SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
const INFORMATION_URI = "https://opensecuritybot.vercel.app";

const LEVELS = ["note", "note", "warning", "error", "error"] as const; // index = severityRank

/** critical/high → error, medium → warning, low/info → note (SARIF 2.1.0 §3.27.10). */
export function severityToLevel(severity: string | undefined): "error" | "warning" | "note" {
  return LEVELS[severityRank(severity)] ?? "note";
}

/** Stable across runs and independent of the finding id or order: target + CVE/template/title. */
export function findingFingerprint(f: Finding): string {
  return createHash("sha256").update(findingSignature(f)).digest("hex").slice(0, 32);
}

function ruleIdOf(f: Finding): string {
  const candidates = [f.template_id, f["template-id"], f.ruleId, f.tool, f.id];
  const id = candidates.find((v): v is string => typeof v === "string" && v.trim().length > 0);
  return id?.trim() ?? "VAPT";
}

/** Audit findings carry the exact source location; scoped paths become file URIs. */
function locationOf(f: Finding): Record<string, unknown> {
  const raw = f.raw && typeof f.raw === "object" && !Array.isArray(f.raw) ? (f.raw as Record<string, unknown>) : undefined;
  const file = typeof raw?.file === "string" && raw.file.trim() ? raw.file.trim() : undefined;
  const line = typeof raw?.line === "number" && Number.isFinite(raw.line) ? Math.trunc(raw.line) : undefined;
  const artifact = file ?? (isPathLike(f.target) ? f.target : undefined);
  if (artifact) {
    const uri = isAbsolute(artifact) ? pathToFileURL(artifact).href : artifact.replaceAll("\\", "/");
    return {
      physicalLocation: {
        artifactLocation: { uri },
        ...(line !== undefined && line > 0 ? { region: { startLine: line } } : {}),
      },
    };
  }
  // Code scanning requires a location on every result but rejects foreign URI schemes
  // ("https did not match the checkout scheme file"), so network findings anchor on a
  // repo-relative path derived from the target; the URL stays readable in logicalLocations.
  return {
    physicalLocation: { artifactLocation: { uri: networkAnchor(f.target) } },
    logicalLocations: [{ fullyQualifiedName: f.target, kind: "resource" }],
  };
}

/** `https://app.example.com:8443/admin?x=1` → `app.example.com/admin` (no scheme, port or query). */
function networkAnchor(target: string): string {
  let host: string;
  let path: string;
  try {
    const url = new URL(target);
    host = url.hostname;
    path = url.pathname;
  } catch {
    host = hostOf(target);
    path = "";
  }
  const segments = [host, ...path.split("/")].filter((s) => s.length > 0);
  return segments.map(encodeURIComponent).join("/") || "target";
}

function resultProperties(f: Finding, triage?: TriageResult): Record<string, unknown> {
  const properties: Record<string, unknown> = {
    target: f.target,
    findingId: f.id,
    severity: f.severity ?? "unknown",
  };
  if (f.tool) properties.tool = f.tool;
  if (triage) {
    properties.triageVerdict = triage.triage.isLikelyTruePositive ? "true-positive" : "false-positive";
    properties.confidence = triage.confidence;
    properties.adjustedSeverity = triage.triage.adjustedSeverity;
    properties.owaspCategory = triage.triage.owaspCategory;
    properties.flaggedForManualReview = triage.flaggedForManualReview;
  }
  return properties;
}

/**
 * Build a SARIF 2.1.0 log from findings plus (optional) triage results. Findings without a
 * result still export, gated on their scanner severity, so a partial triage run is still
 * useful to CI.
 */
export function toSarif(
  findings: Finding[],
  results: TriageResult[],
  provenance: SarifProvenance,
  options: { failures?: string[] } = {},
): SarifLog {
  const byId = new Map(results.map((r) => [r.findingId, r]));
  const rules = new Map<string, SarifRule & { rank: number }>();
  const exported: Array<{ f: Finding; ruleId: string; triage?: TriageResult }> = [];

  for (const f of findings) {
    const ruleId = ruleIdOf(f);
    const triage = byId.get(f.id);
    const severity = triage?.triage.adjustedSeverity ?? f.severity;
    const rank = severityRank(severity);
    const level = severityToLevel(severity);
    const existing = rules.get(ruleId);
    if (existing) {
      if (rank > existing.rank) {
        existing.rank = rank;
        existing.defaultConfiguration.level = level;
      }
    } else {
      rules.set(ruleId, {
        id: ruleId,
        shortDescription: { text: String(f.title ?? f.target) },
        defaultConfiguration: { level },
        properties: { severity: severity ?? "unknown", ...(f.tool ? { tool: f.tool } : {}) },
        rank,
      });
      exported.push({ f, ruleId, triage });
      continue;
    }
    exported.push({ f, ruleId, triage });
  }

  const ruleList = [...rules.values()].map(({ rank: _rank, ...rule }) => rule);
  const ruleIndex = new Map(ruleList.map((r, i) => [r.id, i]));
  const failures = options.failures ?? [];

  const run: SarifRun = {
    tool: {
      driver: {
        name: "opensecuritybot",
        informationUri: INFORMATION_URI,
        ...(provenance.tool.match(/(\d+\.\d+\.\d+)$/)?.[1] ? { semanticVersion: provenance.tool.match(/(\d+\.\d+\.\d+)$/)![1] } : {}),
        rules: ruleList,
      },
    },
    results: exported.map(({ f, ruleId, triage }) => ({
      ruleId,
      ruleIndex: ruleIndex.get(ruleId) ?? 0,
      level: severityToLevel(triage?.triage.adjustedSeverity ?? f.severity),
      message: { text: triage?.explanation?.trim() || String(f.title ?? f.description ?? f.target) },
      locations: [locationOf(f)],
      partialFingerprints: { "vaptFindingSignature/v1": findingFingerprint(f) },
      properties: resultProperties(f, triage),
    })),
    invocations: [
      {
        executionSuccessful: failures.length === 0,
        toolExecutionNotifications: failures.map((failure) => ({
          level: "error" as const,
          message: { text: `triage failed: ${failure}` },
        })),
      },
    ],
    properties: { provenance },
  };

  return { version: "2.1.0", $schema: SARIF_SCHEMA, runs: [run] };
}
