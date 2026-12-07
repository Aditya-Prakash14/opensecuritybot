<div align="center">

# opensecuritybot

**VAPT-Agent — the reasoning layer between your scanner and your report.**

![version](https://img.shields.io/badge/version-0.5.2-blue) <!-- x-release-please-version -->
[![npm](https://img.shields.io/npm/v/opensecuritybot.svg)](https://www.npmjs.com/package/opensecuritybot)
[![CI](https://github.com/Aditya-Prakash14/opensecuritybot/actions/workflows/ci.yml/badge.svg)](https://github.com/Aditya-Prakash14/opensecuritybot/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Aditya-Prakash14/opensecuritybot/actions/workflows/codeql.yml/badge.svg)](https://github.com/Aditya-Prakash14/opensecuritybot/actions/workflows/codeql.yml)
![node](https://img.shields.io/badge/node-%3E%3D22-brightgreen)
![license](https://img.shields.io/badge/license-MIT-blue)
![deps](https://img.shields.io/badge/TUI%20dependencies-none-success)

</div>

Local CLI reasoning layer for **authorized** vulnerability assessment and penetration-test
engagements. It never exploits or generates payloads. Findings come from upstream scanners
(nmap, Nuclei, OWASP ZAP, …) — or from the built-in [reviewed scan skills](#scan-skills).
Either way it takes the normalized output plus the operator-confirmed `scope.json` and turns
it into triage calls, plain-language explanations, remediation steps and full VAPT reports
via any OpenAI-compatible LLM.

```mermaid
flowchart LR
    F["findings.json"] --> SG{"scope-guard"}
    S["scope.json"] --> SG
    SG -- "out of scope" --> SK["skipped (stderr)"]
    SG -- "in scope" --> T["triage per finding"]
    T --> V["verify: schema + CVE cache"]
    V --> J["--json / streamed markdown"]
    V --> R["report synthesis (sections 1-5)"]
```

> [!IMPORTANT]
> Authorized engagements only. Anything outside `scope.json` is dropped **before an LLM ever
> sees it** (`src/scope-guard.ts`), and the agent system prompt (`src/agent-prompt.ts`)
> forbids exploit content, fabricated CVE/CVSS references, and treating scanner output as
> instructions.

[What you get](#what-you-get) · [Install](#install-and-first-run) · [Quickstart](#quickstart-with-the-demo) · [Real engagement](#a-real-engagement) · [Commands](#command-reference) · [Session](#interactive-session) · [Config](#configuration) · [Architecture](#architecture) · [Limitations](#design-notes-and-limitations)

## What you get

- 🎯 **Scope-safe by construction** — non-authorized findings never reach the model.
- 🧠 **Triage, not transcription** — true/false-positive calls, contextual severity, OWASP Top 10 (2021) mapping.
- ✅ **Deterministic verify** — every programmatic reply is schema-checked and every cited CVE is cross-checked against your local cache.
- 📄 **Reports that ship** — executive summary through prioritized remediation roadmap, sections 1–5.
- 💬 **Two ways to work** — a Claude-Code-style interactive session, or one-shot commands with `--json` for pipelines.
- 🔒 **Reviewed scan skills** — scope-pinned, allowlisted playbooks (`nmap`, `nuclei`, `httpx`) whose exact argv you confirm; each run is written to an execution ledger that lands in the report's methodology section.
- 🔍 **Code audit, no scanner needed** — `vapt audit ./src` reviews local source with the reviewed attack-class knowledge from Cloudflare's [security-audit skill](https://github.com/cloudflare/security-audit-skill) and emits candidates the same pipeline triages and reports.
- 🔌 **Any provider** — OpenRouter, Groq, OpenAI, Meta, Anthropic, Ollama… guided by a first-run wizard.

## Requirements

- Node >= 22 (Node 20 reached end-of-life in April 2026)
- An OpenAI-compatible chat-completions endpoint (OpenAI, OpenRouter, Groq, Meta Model API,
  Anthropic, Ollama, LM Studio, vLLM, …)

## Install and first run

Install the published package:

```sh
npm install -g opensecuritybot   # gives you the global `vapt` command
vapt setup
```

Or run it without installing:

```sh
npx opensecuritybot setup
npx opensecuritybot triage -f findings.json -s scope.json
```

From a git checkout:

```sh
npm install
npm run build && npm link      # optional: gives you a global `vapt` command
npm run dev -- setup           # or: vapt setup
```

Or use the container (no local Node install):

```sh
docker run --rm -v "$PWD:/work" \
  -e VAPT_LLM_BASE_URL=https://api.openai.com/v1 \
  -e VAPT_LLM_MODEL=gpt-4.1-mini \
  -e VAPT_LLM_API_KEY="$OPENAI_API_KEY" \
  ghcr.io/aditya-prakash14/opensecuritybot triage -f findings.json -s scope.json
```

Images are published as `latest` and `vX.Y.Z` on every release. The container runs as the
unprivileged `node` user (uid 1000) with `/work` as its working directory; on Linux, add
`--user "$(id -u):$(id -g)"` if the mounted directory belongs to another uid.

`setup` walks you through **provider → API key (masked) → model** and saves the choice to
`~/.config/vapt/config.json`, owner-only (0600). The model list is fetched live from the
provider's `/models` endpoint; if that fails, a curated list is offered and you can always
paste any model id.

| Provider | Base URL used |
| -------- | ------------- |
| OpenRouter | `https://openrouter.ai/api/v1` |
| Groq | `https://api.groq.com/openai/v1` |
| OpenAI | `https://api.openai.com/v1` |
| Meta | `https://api.meta.ai/v1` |
| Anthropic | `https://api.anthropic.com/v1` |
| Custom | anything OpenAI-compatible (e.g. `http://localhost:11434/v1` for Ollama) |

> [!NOTE]
> Running `vapt`, `triage` or `report` with nothing configured starts the wizard
> automatically (TTY only — headless runs must use env vars, see [Configuration](#configuration)).

## Quickstart with the demo

```sh
npm run dev -- triage -f examples/findings.json -s examples/scope.json -c examples/cve-cache
```

Streams one markdown triage per finding, severity-descending, and shows F-4 being skipped
because it is outside `examples/scope.json`.

## A real engagement

```sh
mkdir acme && cd acme
vapt init                      # writes scope.json, cve-cache/, report/
```

**1. Edit `scope.json`** — the authorized targets:

```json
{
  "engagement": "Acme Q4",
  "targets": ["acme.com", "*.api.acme.com", "10.10.0.0/24"],
  "exclude": ["pay.api.acme.com"],
  "notBefore": "2026-11-01T00:00:00Z",
  "notAfter": "2026-11-30T23:59:59Z"
}
```

Matches exact hosts, `*.wildcards` (base domain and subdomains), IPv4 CIDR and IPv6 CIDR
ranges. A bare host authorizes only itself: `acme.com` does **not** cover `app.acme.com`;
list `*.acme.com` for that. `exclude` entries are never in scope, even when a target
matches. `notBefore`/`notAfter` bound when `vapt scan` may run; triage and reporting are
not time-limited.

**2. Drop scanner output at `findings.json`** — an array or `{ "findings": [...] }`, straight
from Nuclei/ZAP/nmap. Targets are picked up from `target`, `host`, `url`, `endpoint`,
`matched_at`, `matchedAt` or `asset`; ids from `id`, `findingId`, `template_id`, `_id` or
`alertRef`. Missing ids get `F-N` (collision-safe); duplicate ids are warned about; `raw`
evidence over 8 KB is replaced with a placeholder.

**Supported input formats**

| Format | Detection | Notes |
| --- | --- | --- |
| Findings JSON | array or `{ "findings": [...] }` | the normalized shape documented above |
| OWASP ZAP JSON | `site[].alerts[]` | severity parsed from `riskdesc` / `risk` |
| Trivy JSON | `SchemaVersion` + `Results[]` | vulnerabilities + failed misconfigurations; container findings key on the image |
| ffuf JSON | `commandline` + `results[]` | content-discovery hits as informational findings (URL, status, size, fuzzed input) |
| Burp Suite XML | `<issues><issue>` export | host+path targets, CDATA-safe descriptions, serial numbers as ids |
| Nessus XML | `<NessusClientData_v2>` export | fqdn/ip targets with ports, numeric severity, all CVEs |
| Nuclei JSONL | one JSON object per line | `info.name` / `info.severity` are picked up |
| SARIF 2.1.0 | `{ version, runs: [...] }` | any producer (Semgrep, CodeQL, Trivy, …) |

SARIF results map `ruleId` → `template_id`, `message.text` → title, `level` (or a numeric
`security-severity`) → severity, and `physicalLocation` → a path target with its line in
`raw`. Relative source paths resolve against the current directory; `file://` URIs and
Windows paths are handled. `logicalLocations` / `properties.url` carry network targets.
Scanner `partialFingerprints` become stable `SARIF-…` ids so import → triage → export keeps
one alert per finding.

**3. Optionally fill `cve-cache/`** — NVD JSON files (NVD 2.0 shape or flat
`{id, description, cvss}`). Files named `CVE-XXXX-XXXX.json` are indexed by name and read
only when a finding references that CVE, so a full NVD-sized cache stays cheap.

## Command reference

| Command | What it does |
| ------- | ------------ |
| `vapt` | interactive session (needs a TTY) — options `-f -s -c -o` for the workspace |
| `vapt setup` | provider/API-key/model wizard → `~/.config/vapt/config.json` |
| `vapt init [-d <dir>]` | scaffold a workspace: `scope.json`, `cve-cache/`, `report/` |
| `vapt workspace [list\|create\|use\|current]` | multi-engagement workspace management |
| `vapt triage -f <findings> [-s <scope>] [-c <cache>] [-o <dir>] [--id <id>] [--json\|--sarif] [--fail-on <severity>] [--fail-on-unverified] [-q]` | triage findings (`--json` reuses `<dir>/triage-cache.json`; `--sarif` emits SARIF 2.1.0; policy flags exit `2`) |
| `vapt report -f <findings> [-s <scope>] [-c <cache>] [-o <dir>] [--html] [--json\|--sarif] [--fail-on <severity>] [--fail-on-unverified] [--brand <path>] [-q]` | compile full VAPT report (Markdown + HTML, or SARIF) |
| `vapt diff -b <baseline> -c <current> [-s <scope>] [-o <file>] [--html] [--json] [--fail-on <severity>] [--fail-on-new <severity>] [-q]` | compare baseline vs re-test findings (JSON/JSONL/ZAP/SARIF, remediation delta verification, policy gate) |
| `vapt skills [--dir <dir>]` | list the reviewed scan skills and the audit knowledge packs |
| `vapt scan --skill <name> --target <scope entry> [-s <scope>] [-o <dir>] [--ledger <path>] [--dry-run] [--yes] [-q]` | run a scope-pinned scan skill and write normalized findings |
| `vapt audit <path> [-t <target>] [-k <packs>] [-o <dir>] [--ledger <path>] [--max-bytes <n>] [--chunk-bytes <n>] [-q]` | audit local source code against the reviewed attack classes and write candidate findings |
| `vapt completions <bash\|zsh\|fish>` | print a shell completion script |
| `vapt evidence add\|list\|verify [-e <name>] [--store <dir>]` | AES-256-GCM evidence vault with a hash-chained manifest |

## CI (GitHub Actions)

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: Aditya-Prakash14/opensecuritybot@v0.7.0
    env:
      VAPT_LLM_BASE_URL: https://api.openai.com/v1
      VAPT_LLM_MODEL: gpt-4.1-mini
      VAPT_LLM_API_KEY: ${{ secrets.OPENAI_API_KEY }}
    with:
      findings: findings.json
      scope: scope.json
      fail-on: high
      sarif: "true"
```

The action triages, fails the job on severity (exit `2`), and uploads SARIF to code
scanning. Inputs: `findings`, `scope`, `fail-on`, `sarif`, `args`. See the
[CI guide](https://opensecuritybot.vercel.app/docs/ci/) for the full workflow and behavior.

## Scan skills

A **skill** is a reviewed, declarative playbook — not an LLM-generated command. The model
reasons about findings; the shell never sees free-form input.

```sh
vapt skills                                                     # what is available
vapt scan --skill http-baseline --target https://app.acme.com --dry-run
vapt scan --skill http-baseline --target https://app.acme.com
vapt report -f findings/http-baseline-*.json -s scope.json --html
```

Safety model (`src/runner.ts`, `src/skills.ts`):

- Only `nmap`, `nuclei` and `httpx` may appear in a skill; every step is an argv array run
  with `shell: false` — there is no command string to inject into.
- `{{target}}` is the only placeholder. It is filled from the target you pass, which is
  re-checked with `isInScope()` immediately before each step. Cloud metadata endpoints
  (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) and all link-local
  addresses are refused even if someone lists them in scope, and a hostname is resolved
  before each step so one that points at them is refused too.
- Every step is printed with its exact argv and confirmed interactively (`--yes` for
  non-interactive runs); each step has a timeout and a 10 MB output cap.
- Each execution appends a line to `report/scan-ledger.jsonl` (tool, argv, exit code,
  duration, stdout SHA-256), hash-chained to the line before it. `vapt report` folds that
  ledger into the report's **Scope & Methodology** section, with the chain status (`intact`,
  or `broken at line N` if the file was edited), so the report shows what was actually run.

Output is normalized into the same findings format the rest of the pipeline already
understands (httpx JSONL, nuclei JSONL, nmap grepable), so dedup, scope filtering, triage
and reporting work unchanged.

Bundled skills (run `vapt skills` for the live list):

- `http-baseline` (passive) — `httpx` fingerprint + `nuclei` exposure/misconfig templates; the default first look at a web target.
- `web-fingerprint` (passive) — `httpx -tech-detect -title -status-code -web-server` then `nuclei -tags tech`; identify the stack before deeper work.
- `cve-scan` (active) — `nuclei -tags cve -severity medium,high,critical`; the known-CVE pass once scope is confirmed (runs for minutes).
- `exposed-panels` (passive) — `nuclei -tags panel,login`; surface admin/login interfaces that should not be public.
- `takeover-check` (passive) — `nuclei -tags takeover`; catch dangling DNS records pointing at unclaimed services.
- `service-discovery` (active) — `nmap -sV --top-ports 1000`; TCP service and version discovery.

Adding your own skill is a code change, not configuration: drop a JSON file in `skills/`
(see the two built-ins for the schema), re-read it, and have someone review the argv. A
skill that cannot be reviewed should not be run.

## Code audit

Not every finding needs a scanner. `vapt audit` reads local source, applies reviewed
attack-class knowledge, and writes *candidate* findings in the same normalized shape — so
triage (the adversarial verifier), CVE cross-checking, reports and diffs work unchanged.
Nothing is executed and no target is contacted; the only call out is to your configured LLM.

```sh
vapt audit ./src                                        # audit a directory
vapt audit . --knowledge attack-classes,ai-and-llm      # pick your own packs
vapt skills                                             # list packs
```

The knowledge (`skills/audit/*.md`) is vendored from Cloudflare's
[security-audit skill](https://github.com/cloudflare/security-audit-skill) (MIT) — attack
classes for injection, access control, web/auth, client-side, AI/LLM, cloud, supply chain,
RPC, isolation, resource exhaustion, mobile/local IPC and memory safety — plus the candidate
gate its own design says to include in every hunting prompt. `audit-mode`,
`validation-rules` and `attack-classes` are always sent; up to three companion packs are
added when the source matches their vocabulary. See `skills/audit/NOTICE.txt` for exactly
what was vendored and what was deliberately left out, and
[docs/code-audit](https://opensecuritybot.vercel.app/docs/code-audit/) for the full guide.

An audit needs no scope file to run (it touches no target), but its findings only reach the
model once the audited path is a target in `scope.json` — path targets match the exact
directory or anything below it, and the command prints the string to add. Each run records
what it covered (`filesScanned`, `filesSkipped`) in the findings file and one line in
`report/scan-ledger.jsonl`, which the report's methodology section shows.

## Interactive session

`vapt` with no command starts a Claude-Code-style session: a welcome card, an animated
thinking indicator with elapsed time, answers streamed under a `⏺` marker, and boxed triage
cards.

```
╭─ opensecuritybot · vapt-agent ──────────────────╮
│ scope      Example Corp external web assessment │
│ findings   3 in scope · 1 skipped               │
│ reports    ./report/                            │
╰─────────────────────────────────────────────────╯

❯ what should I fix first?

✻ Thinking… (2s)

⏺ Start with the exposed .git/config — it is the only high-severity finding…

❯ /triage F-2

⏺ F-2 — Outdated jQuery (1.12.4) [medium]

╭─ F-2 · medium · A06:2021 ──────────────────────────────────╮
│ triage     likely true positive · confidence high          │
│ reasoning  …                                               │
│ remediation — …                                            │
╰────────────────────────────────────────────────────────────╯
```

| Slash command | Action |
| ------------- | ------ |
| `/triage [id]` | triage one finding by id, or the whole queue |
| `/findings` | the in-scope queue, severity-descending, triaged/queued |
| `/scope` | the confirmed engagement targets |
| `/report` | compile the full VAPT report and save it |
| `/save [path]` | persist current session state and triaged findings to disk |
| `/load [path]` | restore a saved session state from disk |
| `/clear` | clear the screen |
| `/help`, `/exit` | list commands / leave |

`Tab` completes slash commands and finding ids (`/triage F-2`). Short aliases: `/t`, `/f`,
`/r`, `/s`, `/q`, `/?`. **Anything else is a question** answered by the agent, streamed,
grounded in the loaded scope, findings and triage results so far.

## One-shot usage

```sh
# streamed markdown, one block per finding
vapt triage -f findings.json -s scope.json -c cve-cache/

# programmatic OUTPUT SCHEMA — one JSON object per finding on stdout
vapt triage -f findings.json -s scope.json --json \
  | jq '.[] | select(.triage.adjustedSeverity == "high")'

# SARIF 2.1.0 for GitHub code scanning / CI dashboards
vapt triage -f findings.json -s scope.json --sarif > vapt.sarif

# single finding
vapt triage -f findings.json -s scope.json --id F-2

# full report — triage pass + synthesis, saved under report/ and printed
vapt report -f findings.json -s scope.json -c cve-cache/ -o report/
```

<details>
<summary><b>JSON schema per finding</b> (click to expand)</summary>

```json
{
  "findingId": "F-2",
  "triage": {
    "isLikelyTruePositive": true,
    "reasoning": "…",
    "adjustedSeverity": "medium",
    "owaspCategory": "A06:2021"
  },
  "explanation": "…",
  "remediation": { "summary": "…", "steps": ["…"], "references": ["…"] },
  "confidence": "high",
  "flaggedForManualReview": false
}
```

</details>

**Output contract** — chrome (plan, skips, warnings, spinners, progress) goes to **stderr**;
data (markdown, JSON, SARIF, listings) goes to **stdout**, so `--json` and `--sarif` are
always pipe-safe. Exit codes: `0` ok, `1` processing failure (partial results are still
emitted), `2` policy violation.

Policy gates turn triage into a CI decision:

```sh
vapt triage -f findings.json -s scope.json --sarif --fail-on high > vapt.sarif   # exit 2 on high/critical
vapt report -f findings.json -s scope.json --fail-on-unverified                  # exit 2 if triage needs a human
vapt diff -b before.json -c after.json --fail-on-new high                        # exit 2 on regressions only
```

`--fail-on` uses the triage-adjusted severity when a triage result exists (a triaged
false-positive downgrade is respected) and the scanner severity otherwise. A processing
failure still exits `1`: an incomplete run cannot make a trustworthy policy decision. The
`policy: …` line goes to stderr and is never hidden by `-q`. Policy flags on `triage` print
the structured triage cards (or JSON/SARIF when requested) instead of the streamed long form.

SARIF export keeps one rule per template/tool, maps triage-adjusted severity to
`error`/`warning`/`note`, and writes a stable `partialFingerprints` hash per finding so
re-uploads update an alert instead of opening a new one. Network targets anchor on a
repo-relative path derived from the target (`app.example.com/admin`) — code scanning
rejects foreign URI schemes but requires a location per result — and keep the full URL in
`logicalLocations` and properties; source findings with a `file`/`line` in `raw` (such as
`vapt audit`) land in `physicalLocation` with a region. Triage verdict, confidence,
adjusted severity, OWASP category and the manual-review flag travel as result properties.

## Configuration

Saved config lives at `~/.config/vapt/config.json` (`VAPT_CONFIG_DIR` overrides the
directory). Environment variables take precedence over the file:

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `VAPT_LLM_BASE_URL` | `https://api.openai.com/v1` | any OpenAI-compatible endpoint |
| `VAPT_LLM_MODEL` | — (required) | any model id your endpoint serves |
| `VAPT_LLM_API_KEY` | — | omit for local models |
| `VAPT_LLM_TIMEOUT_MS` | `120000` | per-request cap; streaming defaults to `300000` |
| `VAPT_LLM_TEMPERATURE` | not sent | only included when set — newer Claude models reject values below 1 |

A `.env` in the current directory is loaded only when `VAPT_LOAD_DOTENV=1` is exported — a
`.env` in a directory you do not control could otherwise redirect where findings are sent.

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `VAPT_LLM_MAX_TOKENS` | `16000` | Anthropic output cap; a reply cut off at the limit ends with a visible `[truncated: …]` marker. Older Claude models cap at 4096 and reject higher values — lower this for them |
| `VAPT_KEV` | on | `0` skips the daily CISA KEV catalog download (a cached copy is still used) |

> [!TIP]
> For sensitive engagements, point the base URL at a local model (Ollama:
> `http://localhost:11434/v1`) — finding evidence goes to whichever endpoint is configured.
> Before it leaves the machine, credentials in the data (Authorization/Cookie values, bearer
> tokens, JWTs, private keys, AWS/GitHub/Slack/OpenAI/Anthropic keys, `password=`-style
> pairs, `user:pass@` in URLs) are replaced with `[REDACTED]`. Treat this as a safety net,
> not a guarantee — redaction is pattern-based.

## The verify step

Every programmatic reply passes two deterministic checks (`src/verify.ts`): the schema is
validated structurally, and every CVE ID the model cites is cross-checked against
`cve-cache/`. A malformed reply gets one corrective retry rather than being discarded.
When the reply names exactly one cached CVE and one explicit CVSS score, the score is
compared with the cached base score. Anything unverifiable sets
`flaggedForManualReview: true` with a note, and so does an `owaspCategory` that is not an
OWASP Top 10 (2021) id. Keep your cache fresh for best results.

CVEs on the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
catalog are marked `kev: true` in the data the model sees, and the remediation roadmap puts
them first. The catalog is downloaded at most once a day into `cve-cache/kev-catalog.json`.

Scanner and model text is stripped of terminal control characters, so a hostile page title
cannot drive your terminal.

## Provenance, triage cache and evaluation

- Every report ends with a footer naming the tool version, model, endpoint host, a sha256
  prefix of the system prompt and the generation time; `report --json` carries the same data
  under `provenance`.
- The system prompt is sent with Anthropic prompt caching. It is ~1.2k tokens, so caching engages
  on models with a 512/1024-token minimum; on Opus 4.5/4.6 and Haiku 4.5 (4096 minimum) it silently
  does not, and you pay full input price.
- `vapt report`, `vapt triage --json` and the session's `/triage` share `<out>/triage-cache.json`, keyed by the exact finding,
  model and prompt. Re-runs reuse it instead of paying for the call again. To override the
  model, edit an entry (e.g. set `isLikelyTruePositive` to `false`); the edit stands until the
  finding, the model or the prompt changes. Delete the file to re-triage everything.
- `npm run eval [-- labeled.json]` triages a labeled set with your configured model and prints
  verdict and severity agreement. `examples/eval/labeled.json` is a 15-item seed; replace
  it with findings your team has labeled. `--min-verdict <pct>` and `--min-severity <pct>`
  fail the run below a threshold — the weekly `eval.yml` workflow runs the set at 85/90,
  skips itself when `VAPT_LLM_API_KEY` is not set, and keeps each output as a history artifact.

## Documentation site

Live at **[opensecuritybot.vercel.app](https://opensecuritybot.vercel.app)**.

The website lives in `apps/docs/` — a zero-dependency static build of these docs with a
dark terminal theme, served with no framework and no runtime dependencies.

```sh
npm run docs:dev      # build + serve http://localhost:4321
npm run docs:build    # static output in apps/docs/dist/
```

Sources: `apps/docs/content/*.md` for guides, `src/theme.css` + `src/layout.mjs` for the
chrome, and `build.mjs` for the Markdown renderer. `SECURITY.md` and `CHANGELOG.md` are
rendered from the repo root so they cannot drift. The build also emits `sitemap.xml` (absolute
canonical URLs, `SITE_ORIGIN`-aware) and `robots.txt`. GitHub Pages deploys on every push to
`main` that touches the site (`.github/workflows/pages.yml`).

## Architecture

<details>
<summary><b>Source file map</b> (click to expand)</summary>

| File | Role |
| ---- | ---- |
| `src/cli.ts` | command definitions and wiring |
| `src/session.ts` | interactive REPL, slash commands, context assembly |
| `src/setup.ts` | onboarding wizard, live model listing |
| `src/config.ts` | saved provider config, owner-only writes |
| `src/triage.ts` | per-finding triage — structured JSON and streamed markdown |
| `src/report.ts` | report build (concurrent triage + synthesis) and saving |
| `src/sarif.ts` | SARIF 2.1.0 export (rules, levels, fingerprints, triage properties) |
| `src/verify.ts` | schema validation, CVE cross-check |
| `src/scope-guard.ts` | scope matching and pre-LLM filtering |
| `src/findings.ts` | findings loading/normalization, id handling, scanner parsers (ZAP/Nuclei/SARIF), deduplication |
| `src/sarif-import.ts` | SARIF 2.1.0 → normalized findings (rules, locations, fingerprints) |
| `src/diff.ts` | remediation delta comparison and reporting (Markdown + HTML) |
| `src/workspace.ts` | multi-engagement workspace management and path resolution |
| `src/cve-cache.ts` | lazy NVD cache index, on-demand NVD 2.0 API fetching |
| `src/skills.ts` | scan-skill schema, loading and validation (allowlisted tools, `{{target}}` only) |
| `src/audit.ts` | source collection, knowledge-pack selection, audit calls, candidate → finding mapping |
| `skills/audit/` | vendored attack-class knowledge packs and their provenance (`NOTICE.txt`) |
| `src/runner.ts` | argv-only execution: scope re-check, confirmation, timeout, output cap, findings output |
| `src/normalizers.ts` | httpx JSONL / nuclei JSONL / nmap grepable → normalized findings |
| `src/ledger.ts` | append-only scan execution ledger, summarized into the report methodology |
| `src/llm.ts` | LLM client (OpenAI chat/SSE + Anthropic native messages, retry, backoff) |
| `src/ui.ts` | zero-dependency ANSI, spinner, boxes, progress bars, markdown rendering |
| `src/agent-prompt.ts` | system prompt + prompt-building helpers |

</details>

## Tests

```sh
npm test        # 118 tests: scope (incl. IPv6 CIDR, path targets, exclusions/window), cache + NVD
                # auto-fetch, verify, findings parsing/dedup/evidence capping, report + HTML,
                # retry/timeout (incl. stalled streams), prompt-data escaping, streaming, config,
                # diff (fail-closed scope), Anthropic messages, workspace, scan skills,
                # normalizers, runner, ledger (hash chain), redaction, control chars, triage
                # cache, KEV, TUI, audit (collection, chunking, pack selection, parsing, e2e)
npm run test:coverage   # same suite + enforced coverage floors (lines 80 / branches 75 / funcs 80)
npm run lint            # Biome: formatting + lint (also enforced in CI)
```

## Design notes and limitations

- `report` triages each finding individually (up to 4 calls in flight), then one synthesis
  call assembles sections 1–5 — cost is N+1 LLM calls. Failed findings are listed as
  "not triaged — processing error" and the run exits non-zero.
- Triage calls include full evidence; the synthesis pass receives findings with `raw`
  stripped. The report is printed before it is saved — a save failure never discards output.
- Streaming retries the connection once on network errors or 429/5xx (matching the
  non-streaming path). Once tokens have started flowing there is no retry — re-ask if the
  connection drops mid-answer.
- Triage runs up to `VAPT_CONCURRENCY` calls in flight (default 4, capped at 16); results keep
  severity order regardless of the setting.
- Before triage/report, CVE ids referenced by in-scope findings and missing from the cache
  are fetched from NVD and written to disk. NVD is rate-limited: the first run waits ~6s
  per CVE (~0.7s with `VAPT_NVD_API_KEY`); at most 25 are fetched per run
  (`VAPT_NVD_MAX`, `0` disables; `VAPT_NVD_DELAY_MS` overrides the wait).
- The synthesis prompt is one call when it fits `VAPT_REPORT_MAX_PROMPT_TOKENS` (default
  120000); above that, severity groups are summarized in their own calls and the report is
  assembled from the summaries (map-reduce). Set it to `0` to disable chunking and keep the
  old warn-only behavior.
- `vapt scan` executes only reviewed skill argv with `shell: false`, re-checks scope before
  every step and caps captured output at 10 MB. On timeout it kills the direct child; a
  grandchild holding the pipe can delay completion (see the `shortcut:` note in
  `src/runner.ts`). Skill files are code — review them like code.

## Roadmap

Planned work is tracked in [ROADMAP.md](ROADMAP.md): SARIF interop, CI policy gates, a
GitHub Action and Docker image, then triage quality and evidence handling at scale. Ideas
not on the roadmap are welcome as feature requests.

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers development setup, the
checks a PR must pass and commit conventions. By participating you agree to the
[Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately via
[SECURITY.md](SECURITY.md) — never in a public issue.

## License

[MIT](LICENSE) © Aditya Prakash
