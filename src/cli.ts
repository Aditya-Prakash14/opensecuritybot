#!/usr/bin/env node
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { Command } from "commander";
import { auditRepo, loadKnowledgePacks } from "./audit.js";
import { COMPLETION_SHELLS, completionScript } from "./completions.js";
import { findCveIds, isKnownExploited, loadCveCache, markKnownExploited, prefetchMissingCves } from "./cve-cache.js";
import { compareFindings, printDiffSummary, renderDiffHtml, renderDiffMarkdown } from "./diff.js";
import { addEvidence, loadEvidence, summarizeEvidence, verifyEvidence } from "./evidence.js";
import { deduplicateFindings, loadFindings } from "./findings.js";
import { loadLedger, summarizeLedger, verifyLedger } from "./ledger.js";
import { llmIdentity } from "./llm.js";
import { EXIT_POLICY, failOnViolations, unverifiedViolations } from "./policy.js";
import {
  applyBranding,
  buildReport,
  loadBranding,
  PROMPT_SHA,
  renderReportHtml,
  saveReport,
  saveReportHtml,
  triageConcurrency,
  triageMemo,
} from "./report.js";
import { runSkill } from "./runner.js";
import { toSarif } from "./sarif.js";
import { assertScanWindow, filterInScope, isInScope, loadScope, scopeEntries } from "./scope-guard.js";
import { startSession } from "./session.js";
import { ensureConfigured, runSetup } from "./setup.js";
import { getSkill, loadSkills, skillApplies } from "./skills.js";
import { sortBySeverity, type TriageCtx, triageFindingMarkdownStream } from "./triage.js";
import type { CveEntry, Finding, Scope, TriageResult } from "./types.js";
import { bold, coral, cyan, dim, findingHeader, formatTriageResult, green, red, spinner, streamMarkdown, truncate, yellow } from "./ui.js";
import { VERSION } from "./version.js";
import { createWorkspace, getActiveWorkspace, listWorkspaces, resolveWorkspacePath, setActiveWorkspace } from "./workspace.js";

interface Prepared {
  scope: Scope;
  findings: Finding[];
  cache: Map<string, CveEntry>;
}

/** Load + dedup + scope-filter. Anything outside scope.json is dropped here, before any LLM call. */
async function prepare(findingPath: string | string[], scopePath: string, cacheDir: string, quiet = false): Promise<Prepared> {
  const resolvedScope = resolveWorkspacePath(scopePath);
  const resolvedCache = resolveWorkspacePath(cacheDir);
  const scope = loadScope(resolvedScope);
  const entries = scopeEntries(scope);

  const rawPaths = Array.isArray(findingPath)
    ? findingPath
    : findingPath.includes(",")
      ? findingPath
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : [findingPath];
  const paths = rawPaths.map((p) => resolveWorkspacePath(p));
  const { findings, skipped, duplicates } = loadFindings(paths);
  const { unique, mergedCount } = deduplicateFindings(findings);
  const { inScope, outOfScope } = filterInScope(unique, entries);
  if (!quiet) {
    for (const s of skipped) console.error(dim(`skip: ${s}`));
    for (const d of duplicates) console.error(yellow(`warn: duplicate finding id — ${d}`));
    if (mergedCount > 0) console.error(dim(`merged: ${mergedCount} duplicate finding(s) across scanners`));
    for (const f of outOfScope) console.error(dim(`skip: out of scope — ${f.id} (${f.target})`));
  }
  if (inScope.length === 0) throw new Error("no in-scope findings to process");

  // Populate the CVE cache before triage: without it the model reasons blind and every cited CVE is flagged unverified.
  const cache = loadCveCache(resolvedCache);
  const cveIds = findCveIds(JSON.stringify(inScope));
  const log = quiet ? undefined : (m: string) => console.error(dim(m));
  await prefetchMissingCves(cveIds, cache, resolvedCache, log);
  await markKnownExploited(cveIds, cache, resolvedCache, log);

  return { scope, findings: sortBySeverity(inScope), cache };
}

/** Policy violations print even under `-q` (the exit code must never be a silent surprise). A processing failure wins over a policy failure. */
function applyPolicy(label: string, violations: string[]): void {
  if (violations.length === 0) return;
  console.error(red(`policy: ${label}: ${violations.join(", ")}`));
  if (process.exitCode !== 1) process.exitCode = EXIT_POLICY;
}

const program = new Command();
program
  .name("vapt")
  .version(VERSION)
  .enablePositionalOptions() // subcommand flags (triage -f …) must not be swallowed by the program-level options
  .description("VAPT-Agent — triage, explain and report scanner findings (authorized engagements only)")
  .option("-f, --findings <path>", "findings JSON for the interactive session", "./findings.json")
  .option("-s, --scope <path>", "confirmed scope file", "./scope.json")
  .option("-c, --cache <dir>", "NVD cve-cache directory", "./cve-cache")
  .option("-o, --out <dir>", "report output directory", "./report")
  .action(async (opts: { findings: string; scope: string; cache: string; out: string }) => {
    await startSession(opts);
  });

program.addHelpText(
  "after",
  `
Examples:
  $ vapt setup                                connect a provider and model
  $ vapt init                                 scaffold scope.json, cve-cache/, report/
  $ vapt                                      interactive session
  $ vapt triage -f findings.json --json       machine-readable triage
  $ vapt report -f findings.json --html       full report (markdown + HTML)
  $ vapt diff -b before.json -c after.json    remediation delta
  $ vapt audit ./src                          source-code audit, no scanner needed

Engagement files: scope.json · findings.json · cve-cache/ · report/
Docs and limitations: README.md`,
);

program
  .command("setup")
  .description("first-run setup: pick a provider, API key and model (saved to ~/.config/vapt/config.json)")
  .action(async () => {
    await runSetup();
    console.error(dim("run `vapt` to start the interactive session"));
  });

program
  .command("init")
  .description("scaffold an engagement workspace (scope.json, cve-cache/, report/)")
  .option("-d, --dir <dir>", "workspace directory", ".")
  .action((opts: { dir: string }) => {
    const dir = opts.dir;
    mkdirSync(dir, { recursive: true });
    const scopePath = join(dir, "scope.json");
    if (existsSync(scopePath)) throw new Error(`${scopePath} already exists — not overwriting`);
    writeFileSync(
      scopePath,
      `${JSON.stringify(
        { engagement: "REPLACE ME — engagement name", targets: ["example.com", "*.api.example.com", "10.10.0.0/24"] },
        null,
        2,
      )}\n`,
    );
    mkdirSync(join(dir, "cve-cache"), { recursive: true });
    mkdirSync(join(dir, "report"), { recursive: true });
    console.error(`${green("created")} ${scopePath}`);
    console.error(`${green("created")} ${join(dir, "cve-cache")}/, ${join(dir, "report")}/`);
    console.error(
      dim(
        `next: edit ${scopePath} with the authorized targets, drop your scanner output at ${join(dir, "findings.json")}, then run \`vapt\``,
      ),
    );
  });

program
  .command("triage")
  .description("triage findings — streamed markdown, or --json for the structured schema")
  .requiredOption("-f, --findings <path>", 'normalized findings JSON (array or { "findings": [...] })')
  .option("-s, --scope <path>", "confirmed scope file", "./scope.json")
  .option("-c, --cache <dir>", "NVD cve-cache directory", "./cve-cache")
  .option("-o, --out <dir>", "directory holding triage-cache.json (shared with `report`)", "./report")
  .option("--id <findingId>", "triage only one finding by id")
  .option("--json", "emit structured JSON instead of markdown")
  .option("--sarif", "emit SARIF 2.1.0 instead of markdown (GitHub code scanning, CI)")
  .option("--fail-on <severity>", "exit 2 when any finding is at/above this severity (triage-adjusted); emits structured triage")
  .option("--fail-on-unverified", "exit 2 when triage flags a finding for manual review; emits structured triage")
  .option("-q, --quiet", "suppress progress messages on stderr")
  .action(
    async (opts: {
      findings: string;
      scope: string;
      cache: string;
      out: string;
      id?: string;
      json?: boolean;
      sarif?: boolean;
      failOn?: string;
      failOnUnverified?: boolean;
      quiet?: boolean;
    }) => {
      await ensureConfigured();
      if (opts.json && opts.sarif) throw new Error("choose one of --json or --sarif");
      const { scope, findings, cache } = await prepare(opts.findings, opts.scope, opts.cache, opts.quiet);
      const queue = opts.id ? findings.filter((f) => f.id === opts.id) : findings;
      if (queue.length === 0) throw new Error(`finding ${opts.id} not found among in-scope findings`);
      if (!opts.quiet) {
        console.error(
          dim(`plan: ${queue.length} finding(s), severity-desc: ${queue.map((f) => `${f.id}(${f.severity ?? "?"})`).join(", ")}`),
        );
      }
      const ctx: TriageCtx = { scope, cache };
      const results: TriageResult[] = [];
      let failed = 0;
      const policyRequested = opts.failOn !== undefined || opts.failOnUnverified === true;
      if (opts.json || opts.sarif || policyRequested) {
        // Concurrent like report(); results keep severity order and failures are reported individually.
        const out: (TriageResult | null)[] = new Array(queue.length).fill(null);
        const failedIds: string[] = [];
        const memo = triageMemo(join(opts.out, "triage-cache.json"));
        let next = 0;
        const worker = async () => {
          while (next < queue.length) {
            const i = next++;
            const f = queue[i]!;
            try {
              out[i] = await memo.triage(f, ctx);
              if (!opts.quiet) console.error(dim(`triaged ${f.id} (${f.severity ?? "?"})`));
            } catch (e) {
              failed++;
              failedIds.push(f.id);
              console.error(red(`fail: ${f.id}: ${(e as Error).message}`));
            }
          }
        };
        await Promise.all(Array.from({ length: Math.min(triageConcurrency(), queue.length) }, worker));
        memo.save(opts.quiet ? undefined : (m) => console.error(dim(m)));
        results.push(...out.filter((r): r is TriageResult => r !== null));
        if (opts.sarif) {
          const { model, endpoint } = llmIdentity();
          const sarif = toSarif(
            queue,
            results,
            {
              tool: `opensecuritybot ${VERSION}`,
              model,
              endpoint,
              promptSha256: PROMPT_SHA,
              generatedAt: new Date().toISOString(),
            },
            { failures: failedIds },
          );
          process.stdout.write(`${JSON.stringify(sarif, null, 2)}\n`);
        } else if (opts.json) {
          process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
        } else {
          for (const r of results) process.stdout.write(`${formatTriageResult(r)}\n`);
        }
      } else {
        for (const [i, f] of queue.entries()) {
          process.stdout.write(findingHeader(f, { index: i + 1, total: queue.length, kev: isKnownExploited(f, cache) }));
          const sp = !opts.quiet ? spinner(`Triaging ${f.id}`) : { stop: () => {} };
          try {
            await streamMarkdown(triageFindingMarkdownStream(f, ctx), { onFirstChunk: () => sp.stop() });
          } catch (e) {
            failed++;
            console.error(red(`fail: ${f.id}: ${(e as Error).message}`));
          } finally {
            sp.stop();
          }
          process.stdout.write("\n");
        }
      }
      if (failed > 0) {
        console.error(red(`${failed}/${queue.length} finding(s) failed`));
        process.exitCode = 1;
      }
      if (opts.failOn !== undefined) applyPolicy(`fail-on ${opts.failOn}`, failOnViolations(queue, results, opts.failOn));
      if (opts.failOnUnverified) applyPolicy("fail-on-unverified", unverifiedViolations(results));
    },
  );

program
  .command("report")
  .description("compile the full VAPT report (exec summary through roadmap) and save it under --out")
  .requiredOption("-f, --findings <path>", "normalized findings JSON (comma-separated or single file)")
  .option("-s, --scope <path>", "confirmed scope file", "./scope.json")
  .option("-c, --cache <dir>", "NVD cve-cache directory", "./cve-cache")
  .option("-o, --out <dir>", "report output directory", "./report")
  .option("--html", "save standalone HTML report in addition to markdown")
  .option("--json", "emit structured JSON payload to stdout instead of markdown")
  .option("--sarif", "emit SARIF 2.1.0 to stdout instead of markdown (files are still saved)")
  .option("--fail-on <severity>", "exit 2 when any finding is at/above this severity (triage-adjusted)")
  .option("--fail-on-unverified", "exit 2 when triage flags a finding for manual review")
  .option("--brand <path>", "branding JSON (client, classification, logo) for the report header")
  .option("-q, --quiet", "suppress progress messages on stderr")
  .action(
    async (opts: {
      findings: string;
      scope: string;
      cache: string;
      out: string;
      html?: boolean;
      json?: boolean;
      sarif?: boolean;
      failOn?: string;
      failOnUnverified?: boolean;
      brand?: string;
      quiet?: boolean;
    }) => {
      await ensureConfigured();
      if (opts.json && opts.sarif) throw new Error("choose one of --json or --sarif");
      const { scope, findings, cache } = await prepare(opts.findings, opts.scope, opts.cache, opts.quiet);
      const branding = opts.brand ? loadBranding(resolveWorkspacePath(opts.brand)) : undefined;
      mkdirSync(opts.out, { recursive: true }); // fail fast: a bad --out path must not cost N+1 LLM calls
      if (!opts.quiet) console.error(dim(`plan: report over ${findings.length} in-scope finding(s) — per-finding triage, then synthesis`));
      const ledgerPath = join(opts.out, "scan-ledger.jsonl");
      const ledger = loadLedger(ledgerPath);
      const chain = ledger.length > 0 ? verifyLedger(ledgerPath) : undefined;
      if (!opts.quiet && ledger.length > 0)
        console.error(dim(`methodology: ${ledger.length} scan step(s) from the execution ledger (hash chain ${chain})`));
      if (chain?.startsWith("broken")) console.error(yellow(`warn: scan ledger hash chain ${chain} — the ledger was modified`));
      const methodology = [summarizeEvidence(getActiveWorkspace() ?? "default"), summarizeLedger(ledger, chain)].filter(Boolean).join("\n");
      const outcome = await buildReport(
        findings,
        { scope, cache, resultsPath: join(opts.out, "triage-cache.json") },
        opts.quiet ? undefined : (msg) => console.error(dim(msg)),
        methodology || undefined,
      );
      const reportMarkdown = branding ? applyBranding(outcome.markdown, branding) : outcome.markdown;
      if (opts.json) {
        process.stdout.write(
          `${JSON.stringify({ scope, findingsCount: findings.length, ...outcome, markdown: reportMarkdown }, null, 2)}\n`,
        );
      } else if (opts.sarif) {
        process.stdout.write(
          `${JSON.stringify(toSarif(findings, outcome.triages, outcome.provenance, { failures: outcome.failures }), null, 2)}\n`,
        );
      } else {
        process.stdout.write(`${reportMarkdown}\n`); // print before saving: a save failure must not discard the report
      }
      let saveFailed = false;
      try {
        const file = saveReport(reportMarkdown, opts.out);
        if (!opts.quiet) console.error(green(`saved: ${file}`));
        if (opts.html) {
          const title = branding?.client
            ? `${branding.client} — VAPT Report`
            : scope.engagement
              ? `${scope.engagement} — VAPT Report`
              : "VAPT Assessment Report";
          const html = renderReportHtml(reportMarkdown, title, branding);
          const htmlFile = saveReportHtml(html, opts.out);
          if (!opts.quiet) console.error(green(`saved: ${htmlFile}`));
        }
      } catch (e) {
        saveFailed = true;
        console.error(yellow(`warn: could not save report (${(e as Error).message}) — printed above only`));
      }
      if (outcome.failures.length > 0) {
        console.error(red(`${outcome.failures.length}/${findings.length} finding(s) failed triage: ${outcome.failures.join("; ")}`));
        process.exitCode = 1;
      }
      if (saveFailed) process.exitCode = 1;
      if (opts.failOn !== undefined) applyPolicy(`fail-on ${opts.failOn}`, failOnViolations(findings, outcome.triages, opts.failOn));
      if (opts.failOnUnverified) applyPolicy("fail-on-unverified", unverifiedViolations(outcome.triages));
    },
  );

program
  .command("skills")
  .description("list the reviewed scan skills and the audit knowledge packs")
  .option("--dir <dir>", "skills directory (default: VAPT_SKILLS_DIR or ./skills)")
  .action((opts: { dir?: string }) => {
    const skills = loadSkills(opts.dir);
    if (skills.length === 0) {
      console.log(dim("no scan skills found"));
    } else {
      console.log(bold("\nScan skills"));
      console.log(dim("─".repeat(50)));
      for (const s of skills) {
        const risk = s.risk === "active" ? red("active") : green("passive");
        console.log(` ${bold(s.name)}  ${risk} ${dim(`· ${s.appliesTo.join("/")} · ${s.steps.map((st) => st.tool).join(" + ")}`)}`);
        console.log(`   ${dim(s.description)}`);
      }
      console.log(dim("\nrun: vapt scan --skill <name> --target <scope entry>"));
    }

    const packs = loadKnowledgePacks();
    if (packs.length > 0) {
      console.log(bold("\nAudit knowledge packs"));
      console.log(dim("─".repeat(50)));
      for (const p of packs) {
        console.log(` ${bold(p.name)}  ${dim(`· ${truncate(p.description, 72)}`)}`);
      }
      console.log(dim("\nrun: vapt audit <path> [--knowledge <name,...|all>]"));
    }
    console.log("");
  });

program
  .command("completions")
  .description("print a shell completion script (bash, zsh, fish)")
  .argument("<shell>", `one of: ${COMPLETION_SHELLS.join(", ")}`)
  .action((shell: string) => {
    const script = completionScript(shell);
    if (!script) throw new Error(`unknown shell "${shell}" — expected one of: ${COMPLETION_SHELLS.join(", ")}`);
    process.stdout.write(script);
  });

program
  .command("scan")
  .description("run a scope-pinned scan skill (reviewed argv only) and write normalized findings")
  .requiredOption("--skill <name>", "skill to run (see `vapt skills`)")
  .requiredOption("--target <target>", "one authorized target from scope.json")
  .option("-s, --scope <path>", "confirmed scope file", "./scope.json")
  .option("-o, --out <dir>", "findings output directory", "./findings")
  .option("--ledger <path>", "append-only execution ledger", "./report/scan-ledger.jsonl")
  .option("--dry-run", "print the exact commands without executing anything")
  .option("-y, --yes", "skip per-step confirmation (required in non-interactive runs)")
  .option("-q, --quiet", "suppress progress messages on stderr")
  .action(
    async (opts: {
      skill: string;
      target: string;
      scope: string;
      out: string;
      ledger: string;
      dryRun?: boolean;
      yes?: boolean;
      quiet?: boolean;
    }) => {
      const scope = loadScope(resolveWorkspacePath(opts.scope));
      const entries = scopeEntries(scope);
      assertScanWindow(scope);
      const skill = getSkill(opts.skill);
      if (!skillApplies(skill, opts.target)) {
        throw new Error(`skill "${skill.name}" does not apply to ${opts.target} (applies to: ${skill.appliesTo.join(", ")})`);
      }
      if (!opts.dryRun && !opts.yes && !process.stdin.isTTY) {
        throw new Error("confirmation needs a TTY — pass --yes for non-interactive runs");
      }
      const rl = !opts.dryRun && !opts.yes ? createInterface({ input: process.stdin, output: process.stderr }) : undefined;
      try {
        const result = await runSkill({
          skill,
          target: opts.target,
          scopeEntries: entries,
          outDir: opts.out,
          ledgerPath: opts.ledger,
          yes: opts.yes ?? false,
          dryRun: opts.dryRun ?? false,
          log: (m) => {
            if (!opts.quiet) console.error(dim(m));
          },
          confirm: async (label, argv) => {
            if (!rl) return false;
            const answer = (await rl.question(`${cyan(`run ${label}`)}\n  ${dim(argv.join(" "))}\n${coral("execute?")} [y/N] `))
              .trim()
              .toLowerCase();
            return answer === "y" || answer === "yes";
          },
        });
        if (opts.dryRun) {
          if (!opts.quiet) console.error(dim("dry run — nothing executed, nothing written"));
          return;
        }
        if (result.findingsPath) {
          console.error(green(`saved: ${result.findingsPath}`));
          console.error(dim(`next: vapt report -f ${result.findingsPath} -s ${opts.scope}`));
        } else {
          console.error(yellow("no findings produced"));
        }
        if (result.failedSteps > 0) {
          console.error(red(`${result.failedSteps}/${skill.steps.length} step(s) failed`));
          process.exitCode = 1;
        }
      } finally {
        rl?.close();
      }
    },
  );

program
  .command("audit <path>")
  .description("audit local source code for vulnerabilities (no scanner needed) and write candidate findings")
  .option("-t, --target <target>", "target string written to each finding (default: the resolved path)")
  .option("-k, --knowledge <names>", 'knowledge packs: comma-separated names or "all" (default: auto-selected for the source)')
  .option("-o, --out <dir>", "findings output directory", "./findings")
  .option("--ledger <path>", "append-only execution ledger", "./report/scan-ledger.jsonl")
  .option("--max-bytes <chars>", "total source budget for one run", "400000")
  .option("--chunk-bytes <chars>", "source budget per LLM call", "120000")
  .option("-q, --quiet", "suppress progress messages on stderr")
  .action(
    async (
      path: string,
      opts: { target?: string; knowledge?: string; out: string; ledger: string; maxBytes: string; chunkBytes: string; quiet?: boolean },
    ) => {
      await ensureConfigured();
      const target = opts.target?.trim() || resolve(path);
      const log = (m: string) => {
        if (!opts.quiet) console.error(dim(m));
      };
      const result = await auditRepo({
        root: path,
        target,
        outDir: opts.out,
        ledgerPath: opts.ledger,
        knowledge: opts.knowledge
          ?.split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        maxBytes: Number(opts.maxBytes),
        chunkBytes: Number(opts.chunkBytes),
        log,
      });
      if (!opts.quiet) {
        console.error(
          dim(`coverage: ${result.filesScanned} file(s) audited, ${result.filesSkipped.length} skipped (recorded in the findings file)`),
        );
        console.error(yellow(`note: source was sent to your configured LLM endpoint (see src/audit.ts)`));
      }
      console.error(green(`saved: ${result.findingsPath} — ${result.findings.length} candidate(s), unverified`));
      if (result.findings.length === 0) return;

      // Findings are only processed after this target is in scope.json; say so before triage fails.
      let inScope = false;
      try {
        inScope = isInScope(target, scopeEntries(loadScope(resolveWorkspacePath("./scope.json"))));
      } catch {
        /* no readable scope.json yet — the hint below covers it */
      }
      if (!inScope) console.error(yellow(`add "${target}" to scope.json targets — out-of-scope findings never reach the model`));
      console.error(dim(`next: vapt triage -f ${result.findingsPath} -s ./scope.json`));
      console.error(dim(`      borderline candidates are the point: vapt triage --json verifies each one`));
    },
  );

const vaultOpts = (cmd: Command): Command =>
  cmd
    .option("-e, --engagement <name>", 'vault store (default: the active workspace, else "default")')
    .option("--store <dir>", "vault directory (default: VAPT_EVIDENCE_DIR or <config dir>/evidence)");

const evidence = program.command("evidence").description("encrypted evidence vault (AES-256-GCM, hash-chained manifest)");
const engagementOf = (opts: { engagement?: string }): string => opts.engagement ?? getActiveWorkspace() ?? "default";

vaultOpts(evidence.command("add <files...>"))
  .description("seal files into the vault")
  .action((files: string[], opts: { engagement?: string; store?: string }) => {
    const engagement = engagementOf(opts);
    const entries = addEvidence(engagement, files, opts.store);
    for (const e of entries) console.error(green(`sealed ${e.id} — ${e.name} (${e.bytes} bytes)`));
    console.error(dim(`vault "${engagement}": ${entries.length} file(s) sealed`));
  });

vaultOpts(evidence.command("list"))
  .description("list vault entries")
  .action((opts: { engagement?: string; store?: string }) => {
    const engagement = engagementOf(opts);
    const entries = loadEvidence(engagement, opts.store);
    if (entries.length === 0) {
      console.log(dim(`vault "${engagement}" is empty`));
      return;
    }
    console.log(bold(`\nEvidence vault — ${engagement}`));
    console.log(dim("─".repeat(50)));
    for (const e of entries) console.log(` ${bold(e.id)}  ${e.name}  ${dim(`${e.bytes} bytes · ${e.addedAt}`)}`);
    console.log(dim(`\nverify with \`vapt evidence verify -e ${engagement}\``));
  });

vaultOpts(evidence.command("verify"))
  .description("check the manifest chain and re-open every entry")
  .action((opts: { engagement?: string; store?: string }) => {
    const engagement = engagementOf(opts);
    const result = verifyEvidence(engagement, opts.store);
    console.log(`${dim("chain")}  ${result.chain === "intact" ? green(result.chain) : yellow(result.chain)}`);
    let failed = 0;
    for (const e of result.entries) {
      if (e.ok) {
        console.log(` ${green("ok")}    ${bold(e.id)}  ${e.name}`);
      } else {
        failed++;
        console.log(` ${red("FAIL")}  ${bold(e.id)}  ${e.name} — ${e.detail}`);
      }
    }
    if (failed > 0 || result.chain.startsWith("broken")) {
      process.exitCode = 1;
    } else {
      console.log(green(`verified ${result.entries.length} entr${result.entries.length === 1 ? "y" : "ies"}`));
    }
  });

program
  .command("diff")
  .description("compare baseline and current scan findings (remediation delta verification)")
  .requiredOption("-b, --baseline <path>", "baseline findings file (JSON, JSONL, or ZAP JSON)")
  .requiredOption("-c, --current <path>", "current findings file after remediation (JSON, JSONL, or ZAP JSON)")
  .option("-s, --scope <path>", "confirmed scope file (filters out-of-scope findings)")
  .option("-o, --out <path>", "save remediation delta report to file (Markdown or HTML)")
  .option("--html", "format report as standalone HTML")
  .option("--json", "emit structured diff JSON to stdout")
  .option("--fail-on <severity>", "exit 2 when any current finding is at/above this severity")
  .option("--fail-on-new <severity>", "exit 2 when a newly introduced finding is at/above this severity")
  .option("-q, --quiet", "suppress progress messages and console summary")
  .action(
    async (opts: {
      baseline: string;
      current: string;
      scope?: string;
      out?: string;
      html?: boolean;
      json?: boolean;
      failOn?: string;
      failOnNew?: string;
      quiet?: boolean;
    }) => {
      opts.baseline = resolveWorkspacePath(opts.baseline);
      opts.current = resolveWorkspacePath(opts.current);
      let baselineFindings = loadFindings(opts.baseline).findings;
      let currentFindings = loadFindings(opts.current).findings;

      if (opts.scope) {
        // A requested scope must be enforced: an unreadable one is an error, never a silent pass.
        const scope = loadScope(resolveWorkspacePath(opts.scope));
        const entries = scopeEntries(scope);
        baselineFindings = filterInScope(baselineFindings, entries).inScope;
        currentFindings = filterInScope(currentFindings, entries).inScope;
      }

      const diff = compareFindings(baselineFindings, currentFindings);
      if (opts.failOn !== undefined) applyPolicy(`fail-on ${opts.failOn}`, failOnViolations(currentFindings, [], opts.failOn));
      if (opts.failOnNew !== undefined) applyPolicy(`fail-on-new ${opts.failOnNew}`, failOnViolations(diff.new, [], opts.failOnNew));

      if (opts.json) {
        process.stdout.write(`${JSON.stringify(diff, null, 2)}\n`);
        return;
      }

      if (!opts.quiet) {
        printDiffSummary(diff);
      }

      const md = renderDiffMarkdown(diff, { baselinePath: opts.baseline, currentPath: opts.current });

      if (opts.out) {
        const content = opts.html ? renderDiffHtml(diff, { baselinePath: opts.baseline, currentPath: opts.current }) : md;
        mkdirSync(dirname(opts.out), { recursive: true });
        writeFileSync(opts.out, content, "utf8");
        if (!opts.quiet) console.error(green(`saved: ${opts.out}`));
      } else if (opts.html) {
        process.stdout.write(`${renderDiffHtml(diff, { baselinePath: opts.baseline, currentPath: opts.current })}\n`);
      } else {
        process.stdout.write(`${md}\n`);
      }
    },
  );

const ws = program.command("workspace").description("manage multi-engagement workspaces");

ws.command("list")
  .description("list all engagement workspaces")
  .action(() => {
    const list = listWorkspaces();
    if (list.length === 0) {
      console.log(dim("no workspaces found — create one with `vapt workspace create <name>`"));
      return;
    }
    console.log(bold("\nEngagement Workspaces"));
    console.log(dim("─".repeat(50)));
    for (const w of list) {
      const activeMark = w.isActive ? green("● [active]") : dim("○");
      console.log(` ${activeMark} ${bold(w.name)} — ${w.engagement ?? "no engagement title"} (${w.targetCount} targets)`);
      console.log(`    ${dim(w.path)}`);
    }
    console.log("");
  });

ws.command("create <name>")
  .description("create a new engagement workspace")
  .option("-e, --engagement <title>", "client engagement title")
  .action((name: string, opts: { engagement?: string }) => {
    const dir = createWorkspace(name, { engagement: opts.engagement });
    console.error(green(`created workspace: ${name} at ${dir}`));
  });

ws.command("use <name>")
  .alias("switch")
  .description("switch active engagement workspace")
  .action((name: string) => {
    setActiveWorkspace(name);
    console.error(green(`active workspace switched to: ${name}`));
  });

ws.command("current")
  .description("display active engagement workspace")
  .action(() => {
    const active = getActiveWorkspace();
    if (!active) {
      console.log(dim("no active workspace selected"));
    } else {
      console.log(`Active workspace: ${green(bold(active))}`);
    }
  });

program.parseAsync().catch((e: unknown) => {
  console.error(red(e instanceof Error ? e.message : String(e)));
  process.exit(1);
});
