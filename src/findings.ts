import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fromSarif, isSarifLog } from "./sarif-import.js";
import type { Finding } from "./types.js";
import { stripControl } from "./ui.js";

const TARGET_KEYS = ["target", "host", "url", "endpoint", "matched_at", "matchedAt", "matched-at", "asset"];
const ID_KEYS = ["id", "findingId", "template_id", "template-id", "_id", "alertRef", "pluginId"];
const MAX_RAW = 8000;

export interface LoadedFindings {
  findings: Finding[];
  skipped: string[];
  duplicates: string[];
}

function pickString(raw: Record<string, unknown>, keys: string[]): string | undefined {
  return keys.map((k) => raw[k]).find((v): v is string => typeof v === "string" && v.trim().length > 0);
}

function parseZapRisk(risk: unknown): string {
  if (typeof risk !== "string") return "info";
  const main = risk.split("(")[0]!.trim().toLowerCase();
  if (main.includes("high")) return "high";
  if (main.includes("medium")) return "medium";
  if (main.includes("low")) return "low";
  if (main.includes("informational") || main.includes("info")) return "info";
  return "low";
}

/**
 * `trivy -f json` (vulnerability, misconfiguration and secret scans). Container/VM findings
 * key on the artifact itself; filesystem and repository scans resolve real paths so scope
 * entries work like `vapt audit` ones. PASS misconfigurations are dropped — only failures are findings.
 */
function parseTrivy(data: any): unknown[] | undefined {
  if (!data || typeof data !== "object" || typeof data.SchemaVersion !== "number" || !Array.isArray(data.Results)) return undefined;
  const artifact = typeof data.ArtifactName === "string" && data.ArtifactName.trim() ? data.ArtifactName.trim() : ".";
  const isImage = data.ArtifactType === "container_image" || data.ArtifactType === "vm_image";
  const out: unknown[] = [];

  for (const r of data.Results) {
    if (!r || typeof r !== "object") continue;
    const resultTarget = typeof r.Target === "string" && r.Target.trim() ? r.Target.trim() : ".";
    const target = isImage ? artifact : resolve(artifact, resultTarget);

    for (const v of Array.isArray(r.Vulnerabilities) ? r.Vulnerabilities : []) {
      const cve = typeof v?.VulnerabilityID === "string" && v.VulnerabilityID.trim() ? v.VulnerabilityID.trim() : undefined;
      const pkg = typeof v?.PkgName === "string" && v.PkgName.trim() ? v.PkgName.trim() : undefined;
      if (!cve || !pkg) continue;
      const version = typeof v.InstalledVersion === "string" && v.InstalledVersion.trim() ? v.InstalledVersion.trim() : "";
      const title = typeof v.Title === "string" && v.Title.trim() ? `${cve}: ${v.Title.trim()}` : `${pkg} ${version} (${cve})`.trim();
      const description = [
        typeof v.FixedVersion === "string" && v.FixedVersion.trim() ? `Fixed in ${v.FixedVersion.trim()}.` : "",
        typeof v.Description === "string" ? v.Description.trim() : "",
      ]
        .filter(Boolean)
        .join(" ");
      out.push({
        id: `${cve} (${pkg})`,
        target,
        title,
        severity: typeof v.Severity === "string" ? v.Severity.toLowerCase() : "info",
        cve: [cve],
        template_id: cve,
        tool: "trivy",
        ...(description ? { description } : {}),
        raw: v,
      });
    }

    for (const m of Array.isArray(r.Misconfigurations) ? r.Misconfigurations : []) {
      if (m?.Status && m.Status !== "FAIL") continue;
      const id = typeof m?.ID === "string" && m.ID.trim() ? m.ID.trim() : undefined;
      if (!id) continue;
      const description =
        typeof m.Message === "string" && m.Message.trim()
          ? m.Message.trim()
          : typeof m.Description === "string"
            ? m.Description.trim()
            : "";
      out.push({
        id: `${id} (${resultTarget})`,
        target,
        title: typeof m.Title === "string" && m.Title.trim() ? m.Title.trim() : id,
        severity: typeof m.Severity === "string" ? m.Severity.toLowerCase() : "info",
        template_id: id,
        tool: "trivy",
        ...(description ? { description } : {}),
        raw: m,
      });
    }
  }
  return out;
}

/**
 * `ffuf -of json` content-discovery output. Every hit becomes an informational finding on the
 * URL; the fuzzed input and response metrics ride along as triage context.
 */
function parseFfuf(data: any): unknown[] | undefined {
  if (!data || typeof data !== "object" || typeof data.commandline !== "string" || !Array.isArray(data.results)) return undefined;
  const out: unknown[] = [];
  for (const r of data.results) {
    if (!r || typeof r !== "object") continue;
    const url = typeof r.url === "string" && r.url.trim() ? r.url.trim() : undefined;
    if (!url) continue;
    const status = r.status === undefined || r.status === null ? "?" : String(r.status);
    const length = r.length === undefined || r.length === null ? "?" : String(r.length);
    const input =
      r.input && typeof r.input === "object"
        ? Object.entries(r.input as Record<string, unknown>)
            .map(([k, v]) => `${k}=${v}`)
            .join(", ")
        : "";
    const type = typeof r["content-type"] === "string" && r["content-type"].trim() ? r["content-type"].trim() : "";
    out.push({
      target: url,
      title: `HTTP ${status} (${length} bytes)${type ? ` · ${type}` : ""}`,
      severity: "info",
      tool: "ffuf",
      ...(input ? { description: `Content discovery hit — ${input}` } : {}),
      status: r.status,
      length: r.length,
      words: r.words,
      lines: r.lines,
      raw: r,
    });
  }
  return out;
}

/** Decode XML entities, unwrapping CDATA, for Burp/Nessus field values. */
function decodeXml(value: string): string {
  const codePoint = (n: number): string => (Number.isInteger(n) && n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : "");
  return value
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex: string) => codePoint(Number.parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_m, dec: string) => codePoint(Number(dec)))
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

/** `High` → `high`, `Information` → `info`; anything unknown stays `info`. */
function burpSeverity(value: string | undefined): string {
  const v = (value ?? "").trim().toLowerCase();
  if (v === "information" || v === "informational") return "info";
  return v || "info";
}

/** Burp Suite XML export: flat `<issues><issue>` records with CDATA-bearing fields. */
function parseBurpXml(content: string): unknown[] {
  const out: unknown[] = [];
  for (const match of content.matchAll(/<issue>([\s\S]*?)<\/issue>/g)) {
    const block = match[1]!;
    const field = (name: string): string | undefined => {
      const m = new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`).exec(block);
      const text = m ? decodeXml(m[1]!).trim() : "";
      return text || undefined;
    };
    const host = field("host") ?? "";
    const path = field("path") ?? "";
    const location = field("location") ?? "";
    const target = /^https?:\/\//i.test(location)
      ? location
      : `${host.replace(/\/+$/, "")}${path ? (path.startsWith("/") ? path : `/${path}`) : ""}`;
    if (!target) continue; // no host/location — nothing scoped to look up
    const detail = field("issueDetail") ?? field("issueBackground");
    const serial = field("serialNumber");
    const confidence = field("confidence");
    out.push({
      ...(serial ? { id: serial } : {}),
      target,
      title: field("name") ?? "Burp issue",
      severity: burpSeverity(field("severity")),
      tool: "burp",
      ...(detail ? { description: detail.length > 2000 ? `${detail.slice(0, 2000)}…` : detail } : {}),
      ...(confidence ? { confidence } : {}),
      raw: { host, path, location, serialNumber: serial, confidence, type: field("type") },
    });
  }
  return out;
}

/** Nessus `.nessus` XML export: `ReportHost` blocks with numeric-severity `ReportItem`s. */
function parseNessusXml(content: string): unknown[] {
  const out: unknown[] = [];
  for (const hostMatch of content.matchAll(/<ReportHost name="([^"]*)">([\s\S]*?)<\/ReportHost>/g)) {
    const hostName = decodeXml(hostMatch[1]!).trim();
    const hostBlock = hostMatch[2]!;
    const fqdn = decodeXml(/<tag name="host-fqdn">([^<]*)<\/tag>/.exec(hostBlock)?.[1] ?? "").trim();
    const host = fqdn || hostName;
    for (const itemMatch of hostBlock.matchAll(/<ReportItem\s+([^>]*)>([\s\S]*?)<\/ReportItem>/g)) {
      const attrs: Record<string, string> = {};
      for (const attr of itemMatch[1]!.matchAll(/([A-Za-z0-9_]+)="([^"]*)"/g)) attrs[attr[1]!] = decodeXml(attr[2]!);
      const body = itemMatch[2]!;
      const field = (tag: string): string | undefined => {
        const m = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`).exec(body);
        const v = m ? decodeXml(m[1]!).trim() : "";
        return v || undefined;
      };
      const port = Number(attrs.port);
      const target = Number.isInteger(port) && port > 0 ? `${host}:${port}` : host;
      if (!target) continue;
      const severity = ["info", "low", "medium", "high", "critical"][Number(attrs.severity)] ?? "info";
      const cves = [...body.matchAll(/<cve>([^<]*)<\/cve>/g)]
        .map((m) => decodeXml(m[1]!).trim().toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c));
      const solution = field("solution");
      const description = [field("description"), solution ? `Solution: ${solution}` : ""].filter(Boolean).join("\n\n");
      const output = field("plugin_output");
      out.push({
        target,
        title: attrs.pluginName || `Nessus plugin ${attrs.pluginID ?? "unknown"}`,
        severity,
        tool: "nessus",
        ...(cves.length ? { cve: cves } : {}),
        ...(description ? { description: description.length > 2000 ? `${description.slice(0, 2000)}…` : description } : {}),
        ...(output ? { plugin_output: output } : {}),
        raw: { ...attrs },
      });
    }
  }
  return out;
}

function parseRawFindingsData(content: string, path: string): unknown[] {
  // Burp Suite XML export (flat <issues><issue> records)
  if (/<issues[\s>]/.test(content)) {
    const issues = parseBurpXml(content);
    if (issues.length === 0) throw new Error(`${path}: Burp XML export contains no <issue> entries`);
    return issues;
  }
  // Nessus `.nessus` export: ReportHost blocks with numeric-severity ReportItems
  if (/<NessusClientData_v2[\s>]/.test(content)) {
    const items = parseNessusXml(content);
    if (items.length === 0) throw new Error(`${path}: Nessus report contains no ReportItem entries`);
    return items;
  }
  let data: unknown;
  try {
    data = JSON.parse(content);
  } catch (err) {
    // Attempt line-delimited JSON (Nuclei JSONL output)
    const lines = content
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length > 0 && lines.every((l) => l.startsWith("{") && l.endsWith("}"))) {
      try {
        return lines.map((l) => {
          const parsed = JSON.parse(l);
          if (parsed?.info && !parsed.title) {
            parsed.title = parsed.info.name ?? parsed.info.title;
            parsed.severity = parsed.severity ?? parsed.info.severity;
          }
          return parsed;
        });
      } catch {
        /* fall through to error */
      }
    }
    throw new Error(`${path}: not readable as JSON or JSONL (${(err as Error).message})`);
  }

  if (Array.isArray(data)) return data;
  // Auto-detect SARIF 2.1.0 (Semgrep, CodeQL, Trivy, ...). Relative code paths resolve against cwd.
  if (isSarifLog(data)) {
    const imported = fromSarif(data);
    if (imported.length === 0)
      throw new Error(`${path}: SARIF log has no results with a usable target (physicalLocation or http(s) logical location)`);
    return imported;
  }
  // Auto-detect Trivy JSON (`trivy -f json`, any scan type)
  const trivy = parseTrivy(data);
  if (trivy) {
    if (trivy.length === 0) throw new Error(`${path}: Trivy report has no vulnerabilities or failed misconfigurations`);
    return trivy;
  }
  // Auto-detect ffuf JSON (`ffuf -of json`)
  const ffuf = parseFfuf(data);
  if (ffuf) {
    if (ffuf.length === 0) throw new Error(`${path}: ffuf output has no results`);
    return ffuf;
  }
  if (Array.isArray((data as any)?.findings)) return (data as any).findings;
  // Auto-detect OWASP ZAP JSON export
  if (Array.isArray((data as any)?.site)) {
    const zapAlerts: unknown[] = [];
    for (const s of (data as any).site) {
      if (Array.isArray(s?.alerts)) {
        for (const a of s.alerts) {
          const target = a?.instances?.[0]?.uri ?? s?.["@name"] ?? s?.name;
          zapAlerts.push({ ...a, target, title: a?.alert ?? a?.name, severity: parseZapRisk(a?.riskdesc ?? a?.risk) });
        }
      }
    }
    if (zapAlerts.length > 0) return zapAlerts;
  }
  throw new Error(
    `${path}: expected a non-empty array, { "findings": [...] }, a SARIF 2.1.0 log or a supported scanner export (ZAP, Trivy, ffuf, Burp, Nessus)`,
  );
}

const KEEP_KEYS = ["title", "description", "severity", "tool", "cve", "template_id", "template-id"];

/** Scanner output is attacker-influenced: strip terminal control chars from every string. */
function cleanStrings(v: unknown): unknown {
  if (typeof v === "string") return stripControl(v);
  if (Array.isArray(v)) return v.map(cleanStrings);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [stripControl(k), cleanStrings(x)]));
  return v;
}

function normalizeFinding(input: unknown): { finding: Finding; autoId: boolean } | null {
  if (!input || typeof input !== "object") return null;
  const raw = cleanStrings(input);
  const o = raw as Record<string, unknown>;
  const target = pickString(o, TARGET_KEYS);
  if (!target) return null;
  const picked = pickString(o, ID_KEYS);
  const finding: Finding = { id: picked ?? "", target };
  for (const k of KEEP_KEYS) if (o[k] !== undefined) finding[k] = o[k];
  // Bulk evidence lives only under `raw`, so MAX_RAW actually bounds what reaches a prompt.
  const size = JSON.stringify(raw).length;
  finding.raw = size > MAX_RAW ? `[evidence omitted: ${size} bytes]` : raw;
  return { finding, autoId: picked === undefined };
}

/** Identity for dedup and baseline/current matching: target + CVE, else target + title. */
export function findingSignature(f: Finding): string {
  const normTarget = (f.target || "").toLowerCase().replace(/\/+$/, "");
  const cveKey = Array.isArray(f.cve) && f.cve.length > 0 ? String(f.cve[0]).toUpperCase() : null;
  const titleKey = String(f.title || f.template_id || f.id || "")
    .toLowerCase()
    .trim();
  return `${normTarget}::${cveKey ?? titleKey}`;
}

/** critical=4 … info=0, unknown=-1. One ordering for sort, dedup and drift. */
export function severityRank(s?: string): number {
  switch ((s ?? "").toLowerCase()) {
    case "critical":
      return 4;
    case "high":
      return 3;
    case "medium":
      return 2;
    case "low":
      return 1;
    case "info":
    case "informational":
      return 0;
    default:
      return -1;
  }
}

/** Deduplicate findings across multiple scanners based on target + (cve || title || id). */
export function deduplicateFindings(findings: Finding[]): { unique: Finding[]; mergedCount: number } {
  const map = new Map<string, Finding>();
  let mergedCount = 0;

  for (const f of findings) {
    const sig = findingSignature(f);

    if (map.has(sig)) {
      const existing = map.get(sig)!;
      mergedCount++;
      if (f.tool && existing.tool && !existing.tool.includes(f.tool)) {
        existing.tool = `${existing.tool}, ${f.tool}`;
      }
      if (severityRank(f.severity) > severityRank(existing.severity)) {
        existing.severity = f.severity;
      }
    } else {
      map.set(sig, { ...f });
    }
  }

  return { unique: [...map.values()], mergedCount };
}

/**
 * Load and normalize one or more findings files (array, { "findings": [...] }, ZAP JSON, or Nuclei JSONL).
 * Auto-generated ids skip past any id the input already uses; duplicate input ids are reported across files.
 */
export function loadFindings(pathOrPaths: string | string[]): LoadedFindings {
  const paths = Array.isArray(pathOrPaths) ? pathOrPaths : [pathOrPaths];
  const allFindings: Finding[] = [];
  const allSkipped: string[] = [];
  const allDuplicates = new Set<string>();
  const used = new Set<string>();
  let nextAuto = 1;

  for (const path of paths) {
    let content: string;
    try {
      content = readFileSync(path, "utf8").trim();
    } catch (e) {
      throw new Error(`${path}: not readable (${(e as Error).message})`);
    }
    const arr = parseRawFindingsData(content, path);
    if (!Array.isArray(arr) || arr.length === 0) throw new Error(`${path}: expected a non-empty array or { "findings": [...] }`);

    const entries = arr.map((raw, i) => ({ i, normalized: normalizeFinding(raw) }));
    for (const { normalized } of entries) {
      if (!normalized || normalized.autoId) continue;
      if (used.has(normalized.finding.id)) allDuplicates.add(normalized.finding.id);
      used.add(normalized.finding.id);
    }

    for (const { i, normalized } of entries) {
      if (!normalized) {
        allSkipped.push(`${paths.length > 1 ? `${path} ` : ""}entry #${i + 1}: no target/host/url field`);
        continue;
      }
      const { finding, autoId } = normalized;
      if (autoId) {
        while (used.has(`F-${nextAuto}`)) nextAuto++;
        finding.id = `F-${nextAuto}`;
        used.add(finding.id);
      }
      allFindings.push(finding);
    }
  }

  return { findings: allFindings, skipped: allSkipped, duplicates: [...allDuplicates] };
}
