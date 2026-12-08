# Roadmap

Where opensecuritybot goes next. Checkboxes track progress; each phase ships as its own
release. Tasks are sized for agent-assisted part-time work (days, not weeks), and every
code task includes its tests.

**Current state:** v0.5.2 on npm; v0.6.0 release PR open (covers repo tooling, CI matrix,
release automation). The local pipeline — triage → verify → report, scan skills, code
audit — is feature-complete for single-operator use.

**Thesis for the next phases:** the tool is polished as a *local* tool. Value now compounds
by connecting it to the ecosystem: SARIF in both directions, CI policy gates, and
distribution (Action + Docker). Quality-at-scale and evidence handling follow. A parallel
**Launch & adoption** track turns those assets into users — research says distribution, not
code, is the current bottleneck.

---

## Open release chores (do first)

- [ ] Review and merge release PR **#11** (`chore(main): release opensecuritybot 0.6.0`)
  - [x] Delete the duplicated `scope-guard` changelog line (merge-commit artifact)
  - [ ] Merging publishes 0.6.0 to npm via the release → OIDC workflow
- [x] Triage dependabot PR **#10** (`commander`, `@types/node`) — merge or close
- [x] Decide the canonical homepage URL — canonical is `opensecuritybot.tech`
      (the `.vercel.app` domain now redirects to it); repo field, README and docs aligned
- [ ] (Optional) Approve the `action_required` runs on the release PR so CI shows on it —
      `publish.yml` re-runs build + tests before publishing either way

---

## Launch & adoption (parallel track — launch Tue Jan 12, 2027)

**Goal:** go from 0 stars / ~73 downloads a month to a launched tool with proven triage
quality. Research verdict: the code is not the bottleneck — distribution and one proof
asset are. No standard benchmark exists for vulnerability *triage*; publishing one is the
open lane (Strix, Shannon and PentestGPT all grew on benchmark-first launches).

### Rules that will burn us if ignored

- [ ] Show HN post must be human-written — HN prohibits LLM-written submissions
- [ ] r/netsec bans tool posts (6-month participation rule): post the eval as research,
      tool links only in the monthly thread
- [ ] Don't launch in December (traffic collapses); target **Tue Jan 12, 2027, 9:00 ET**

### Pre-launch (weeks 1–6)

- [ ] Ship v0.7 (SARIF + GitHub Action) **before** launch day — integrations are the
      growth engine (Semgrep model)
- [ ] README hero: 15s GIF above the fold (money shot: F-4 scope-skip on stderr),
      one-line install, "What this is not: it never exploits" block
- [ ] Record 30s GIF + 3-min terminal demo (YouTube + README embed)
- [ ] **40-finding eval** — Juice Shop + DVWA in Docker; 2 labelers (report Cohen's κ,
      aim > 0.7); 3 models (frontier API, mid-tier API, local 8B via Ollama)
- [ ] Publish 3 posts: local-first triage; "why our AI tool refuses to run anything";
      the eval write-up
- [ ] Docs SEO: `sarif-to-vapt-report`, `ollama-local-model-setup` pages, sitemap.xml,
      JSON-LD, Search Console; GitHub topics + npm keywords (`sarif`, `appsec`,
      `ai-security`, `ollama`, `owasp`, `local-llm`)
- [ ] Seed 6 `good first issue`s: trivy/ffuf normalizers, zsh/fish completions,
      Homebrew formula, Windows setup docs
- [ ] Submit CFPs: BSides San Diego (**Dec 20**), Tampa (**Dec 31**), Prague (**Dec 31**),
      Nashville (**Jan 8**) — abstract: "LLMs as a triage layer, not a hacker"
- [ ] Newsletter pitches (~Jan 5): tl;dr sec, TLDR InfoSec, Unsupervised Learning,
      Risky Bulletin — pitch the finding, not the product

### Launch week (Jan 11–16)

- [ ] Tue 9:00 ET — Show HN; stay in the thread 2+ hours
- [ ] Wed — r/cybersecurity educational write-up (promo <10% of activity; pre-seed by
      commenting from December)
- [ ] Same day — X thread, LinkedIn (consultancy angle)
- [ ] Thu — newsletter follow-ups; Discord/Slack shares (ask mods first)
- [ ] Skip Product Hunt (rewards UI tools, not OSS CLIs)
- [ ] Contingency: if <5 points after 2h, don't repost — reuse as a blog post, push
      awesome-list PRs, re-submit the eval post as a regular HN submission in March

### Post-launch (weeks 7–12)

- [ ] `vapt-action` repo → GitHub Marketplace (Developer Agreement + 2FA)
- [ ] Homebrew tap: `brew tap-new Aditya-Prakash14/homebrew-tap`
- [ ] 2 community answers/week (r/netsec tool thread, SO `nuclei`/`sarif` tags, OWASP Slack)
- [ ] Every bug-filer gets "want to send the fix? I'll review in 24h"; credit in changelog

### Targets

| Metric | Day 30 | Day 90 |
|---|---|---|
| GitHub stars | 100–300 | 400–1k |
| npm downloads/mo | 300–800 | 1–2k |
| External merged PRs | 0–1 | 2–5 |
| Eval verdict agreement | ≥ 70% | ≥ 85% |

Budget: $0–20 (canonical domain only). A flop is survivable: the median Show HN gets 1–3
points — the compounding assets are the eval, newsletters and integrations, not the launch
spike itself.

---

## v0.7.0 — Interop & CI

**Goal:** run inside pipelines; read and write the formats the ecosystem already speaks.

### 1. SARIF 2.1.0 export

- [x] `src/sarif.ts` — `toSarif(findings, results, provenance)`:
  - [x] `runs[].tool.driver` with name/version/`informationUri`
  - [x] `rules[]` from finding templates/ids; `results[]` with severity mapping
        (critical/high → `error`, medium → `warning`, low/info → `note`)
  - [x] `properties`: triage verdict, confidence, adjustedSeverity, OWASP category
  - [x] `partialFingerprints` (stable hash of finding signature) so code scanning dedupes
  - [x] Network findings: repo-relative anchor path in `physicalLocation` (code scanning
        rejects foreign URI schemes), full URL in `logicalLocations` / `properties`
- [x] CLI: `vapt triage --sarif` and `vapt report --sarif` (stdout only, like `--json`)
- [x] Tests: structural SARIF assertions (zero-dep walk), severity mapping, fingerprint stability
- [x] Docs: `cli-reference` + `reports` pages

### 2. SARIF import

- [x] `src/findings.ts` — detect `{ version, runs: [{ tool, results }] }` and map:
      ruleId → id, message.text → title, level → severity,
      `physicalLocation.artifactLocation.uri` → path target (scope-guard already handles
      Windows paths), `logicalLocations` → URL targets
- [x] Use `partialFingerprints` for stable dedup ids
- [x] Fixtures + e2e test: minimal Semgrep, CodeQL and Trivy SARIF through
      loadFindings → scope filter → `vapt diff`
- [x] Docs: supported input formats table in README

### 3. Policy gate (CI exit codes)

- [x] Flags on `triage` / `report` / `diff`: `--fail-on <severity>`,
      `--fail-on-new <severity>` (diff), `--fail-on-unverified`
- [x] Exit contract: `0` ok, `1` processing failure (today's behavior), `2` policy violation
- [x] Tests: each flag, combinations, `-q` quiet mode, no-findings edge
- [x] Docs: "Output contract" section in README + cli-reference

### 4. GitHub Action

- [x] `action.yml` (composite): inputs `findings`, `scope`, `fail-on`, `sarif`, `args`;
      steps: setup-node → `npx opensecuritybot triage` → `codeql-action/upload-sarif`
      (only when findings are present)
- [x] Dogfood workflow in this repo: run on PR label / manual dispatch against a synthetic
      `examples/` engagement
- [x] Docs: a "CI" page with a copy-paste workflow

### 5. Docker image

- [x] Multi-stage `Dockerfile` (node:22-alpine, non-root, OCI labels)
- [x] `publish.yml`: build + push `ghcr.io/aditya-prakash14/opensecuritybot` with
      `vX.Y.Z` + `latest` tags, provenance attestation
- [ ] README quickstart: `docker run --rm ghcr.io/... vapt skills`

**Phase exit criteria:** a GitHub repo can add one workflow file, get triaged findings in
code scanning, and a red/green PR gate — with zero local install.

---

## v0.8.0 — Signal at scale

**Goal:** triage quality and cost stay good as engagement size grows.

### 1. Batch triage

- [ ] Send N findings per call under a token budget (`estimateMessageTokens` exists)
- [ ] Parse an array of results per call; per-finding repair pass; cache key per finding
      unchanged so `triage-cache.json` stays compatible
- [ ] Tests: batch parsing, partial failures, budget splitting

### 2. Correlation pass

- [ ] After per-finding triage, one pass groups by root cause and flags chains
      (e.g. exposed `.git` + leaked credential → one critical path)
- [ ] New report subsection: "Attack paths / related findings"
- [ ] Cache entry type for the correlation result; included in provenance

### 3. Auto-chunked report synthesis

- [x] When the synthesis prompt exceeds `VAPT_REPORT_MAX_PROMPT_TOKENS`, map-reduce
      automatically (per-severity summaries → final assembly) instead of warning only
- [x] Tests: chunk planning, merge order, no content loss on small reports

### 4. Eval regression (nightly)

- [x] `.github/workflows/eval.yml` — schedule + manual dispatch, `VAPT_LLM_*` secrets
- [ ] Expand `examples/eval/labeled.json` 5 → ~50 items (synthetic + public patterns)
- [x] Thresholds (verdict ≥ 85%, severity ±1 ≥ 90%) fail the job; scores in the job summary
- [x] History artifact so drift is visible release-over-release

### 5. Throughput controls

- [ ] `VAPT_CONCURRENCY` env (replaces hardcoded `TRIAGE_CONCURRENCY = 4`)
- [ ] 429-aware backoff tuning per provider; surface cooldowns in progress output

---

## v0.9.0 — Evidence & depth

**Goal:** close the loop on evidence handling and cover the formats SARIF misses.

### 1. Evidence vault

- [x] `vapt evidence add <file...>` — AES-256-GCM encrypted store under the config dir,
      hash manifest chained like `scan-ledger.jsonl`
- [x] `vapt evidence list` / `verify` — integrity check, unwrap keys per engagement
- [x] Report references vault entry ids instead of implying evidence exists
- [x] Tests: round-trip, tamper detection, missing-key errors

### 2. Burp / Nessus normalizers

- [ ] `burp-xml` and `nessus-xml` normalizers (the two major formats SARIF doesn't cover)
- [ ] Fixtures + normalizer tests, wired into the supported-formats table

### 3. Report branding

- [x] Per-engagement template config (client name, classification banner, logo path)
      feeding `renderReportHtml` and the markdown header
- [x] Template validation + tests; sample under `examples/`

### 4. Reviewed plugin loading

- [x] `VAPT_PLUGINS_DIR` for third-party normalizers/skills — same stance as scan skills:
      reviewed code, not configuration; document the review requirement
- [x] Loader with clear errors; loader tests

---

## Not planned (by design)

- **Web UI / SaaS / multi-tenant hosting** — CLI-first is the identity; a UI would eat the
  zero-runtime-dependency budget for no triage-quality gain.
- **PDF report output** — HTML print covers it; PDF needs a heavy dependency.
- **More per-tool parsers before SARIF import** — SARIF makes most of them redundant.
- **Exploit generation, payloads, unattended scanning** — never; the tool reasons about
  findings, it does not weaponize them.

## How to pick something up

- Everything here goes through a PR (the `main` ruleset requires it); conventional commit
  titles (`feat:`, `fix:`, `docs:` …) become changelog entries via release-please.
- New logic needs a test (or an assert-based self-check) — see `CONTRIBUTING.md`.
- Ideas not on this list: open a feature request (`.github/ISSUE_TEMPLATE/feature.yml`);
  out-of-scope ideas are answered with a pointer to the section above.
