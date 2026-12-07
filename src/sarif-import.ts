import { createHash } from "node:crypto";
import { isAbsolute, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Severity } from "./types.js";

/**
 * SARIF 2.1.0 import: map other scanners' results into the normalized finding shape.
 * Deliberately dependency-free in the other direction (this module must not import
 * findings.ts, which imports it) — mapping only, detection lives in loadFindings.
 */

type Obj = Record<string, unknown>;

export function isSarifLog(value: unknown): boolean {
  const o = value as Obj | null;
  return Boolean(o && typeof o.version === "string" && /^2\./.test(o.version) && Array.isArray(o.runs));
}

const LEVEL_SEVERITY: Record<string, Severity> = { error: "high", warning: "medium", note: "low", none: "info" };

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.trim() ? v.trim() : undefined;
}

function obj(v: unknown): Obj | undefined {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : undefined;
}

function arr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

/** CodeQL/Trivy put a numeric CVSS-ish score in rule properties; it beats the coarse level. */
function numericSeverity(rule: Obj | undefined, result: Obj): Severity | undefined {
  for (const source of [result.properties, rule?.properties]) {
    const raw = obj(source)?.["security-severity"];
    const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : Number.NaN;
    if (!Number.isFinite(n)) continue;
    if (n >= 9) return "critical";
    if (n >= 7) return "high";
    if (n >= 4) return "medium";
    if (n > 0) return "low";
  }
  return undefined;
}

function severityOf(rule: Obj | undefined, result: Obj): string {
  const level = str(result.level) ?? str(obj(rule?.defaultConfiguration)?.level) ?? "";
  return numericSeverity(rule, result) ?? LEVEL_SEVERITY[level.toLowerCase()] ?? "info";
}

function ruleOf(result: Obj, rules: Map<string, Obj>): Obj | undefined {
  const inline = obj(result.rule);
  if (inline) return inline;
  const ruleId = str(result.ruleId);
  return ruleId ? rules.get(ruleId) : undefined;
}

/** URI references are not OS paths: decode, unwrap file://, and resolve relative code paths. */
function pathFromUri(uri: string, baseDir: string): string | undefined {
  let value = uri.trim();
  if (!value) return undefined;
  try {
    value = decodeURI(value);
  } catch {
    /* malformed percent-encoding: use the raw value */
  }
  if (/^file:\/\//i.test(value)) {
    try {
      return fileURLToPath(value);
    } catch {
      return undefined;
    }
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return undefined; // http(s) and friends are not code paths
  if (value.startsWith("//")) return value; // UNC
  if (isAbsolute(value)) return value;
  return resolve(baseDir, value);
}

interface Target {
  target: string;
  file?: string;
  line?: number;
}

function targetOf(result: Obj, baseDir: string): Target | undefined {
  const locations = arr(result.locations)
    .map(obj)
    .filter((l): l is Obj => Boolean(l));

  for (const location of locations) {
    const physical = obj(location.physicalLocation);
    const uri = str(obj(physical?.artifactLocation)?.uri);
    if (!uri) continue;
    const path = pathFromUri(uri, baseDir);
    if (!path) continue;
    const line = Number(obj(physical?.region)?.startLine);
    return { target: path, file: uri.replaceAll("\\", "/"), ...(Number.isInteger(line) && line > 0 ? { line } : {}) };
  }

  for (const location of locations) {
    for (const logical of arr(location.logicalLocations).map(obj)) {
      const name = str(logical?.fullyQualifiedName) ?? str(logical?.name);
      if (name && /^https?:\/\//i.test(name)) return { target: name };
    }
  }

  const url = str(obj(result.properties)?.url) ?? str(result.host);
  return url && /^https?:\/\//i.test(url) ? { target: url } : undefined;
}

function tagsOf(rule: Obj | undefined, result: Obj): string[] {
  const tags = [...arr(obj(rule?.properties)?.tags), ...arr(obj(result.properties)?.tags)].map(str).filter((t): t is string => Boolean(t));
  return [...new Set(tags)];
}

/** Stable id from a scanner-provided fingerprint; hashed so any string is shell-safe. */
function fingerprintId(result: Obj): string | undefined {
  const fingerprint = Object.values(obj(result.partialFingerprints) ?? {}).find((v) => typeof v === "string" && v.trim());
  if (typeof fingerprint !== "string") return undefined;
  return `SARIF-${createHash("sha256").update(fingerprint).digest("hex").slice(0, 12)}`;
}

/**
 * Map every SARIF result to a normalized finding. Results without a usable target are
 * dropped (they cannot pass scope-guard); `runs[]`, inline rules and rule extensions are
 * all understood. Relative artifact URIs resolve against `baseDir` (the process cwd in
 * loadFindings), which matches how Semgrep/CodeQL emit paths when run from the repo root.
 */
export function fromSarif(data: unknown, options: { baseDir?: string } = {}): Obj[] {
  const log = obj(data);
  if (!log || !Array.isArray(log.runs)) return [];
  const baseDir = options.baseDir ?? process.cwd();
  const findings: Obj[] = [];
  const usedIds = new Set<string>();

  for (const run of log.runs.map(obj)) {
    if (!run) continue;
    const driver = obj(obj(run.tool)?.driver);
    const tool = str(driver?.name);
    const rules = new Map<string, Obj>();
    for (const component of [driver, ...arr(obj(run.tool)?.extensions).map(obj)]) {
      for (const rule of arr(component?.rules)
        .map(obj)
        .filter((r): r is Obj => Boolean(r))) {
        const id = str(rule.id);
        if (id && !rules.has(id)) rules.set(id, rule);
      }
    }

    for (const result of arr(run.results).map(obj)) {
      if (!result || result.kind === "pass") continue;
      const target = targetOf(result, baseDir);
      if (!target) continue;
      const rule = ruleOf(result, rules);
      const ruleId = str(result.ruleId) ?? str(rule?.id) ?? "SARIF";
      const message = str(obj(result.message)?.text) ?? "";
      const firstLine = message.split("\n")[0]!.slice(0, 300).trim();
      const title = firstLine || str(obj(rule?.shortDescription)?.text) || ruleId;
      const description = str(obj(rule?.fullDescription)?.text) ?? message;
      const cves = tagsOf(rule, result)
        .filter((t) => /^CVE-\d{4}-\d{4,}$/i.test(t))
        .map((t) => t.toUpperCase());

      let id = fingerprintId(result);
      if (id) {
        const base = id;
        let n = 2;
        while (usedIds.has(id)) id = `${base}-${n++}`;
        usedIds.add(id);
      }

      findings.push({
        ...(id ? { id } : {}),
        target: target.target,
        title,
        ...(description ? { description } : {}),
        severity: severityOf(rule, result),
        ...(tool ? { tool } : {}),
        template_id: ruleId,
        ...(cves.length ? { cve: cves } : {}),
        raw: { ...result, ...(target.file ? { file: target.file } : {}), ...(target.line ? { line: target.line } : {}) },
      });
    }
  }
  return findings;
}
