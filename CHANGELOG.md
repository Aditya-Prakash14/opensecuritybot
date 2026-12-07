# Changelog

All notable changes to `opensecuritybot` (bin: `vapt`) are recorded here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0](https://github.com/Aditya-Prakash14/opensecuritybot/compare/opensecuritybot-v0.5.2...opensecuritybot-v0.6.0) (2026-12-07)


### Added

* add documentation, CLI progress bars, CI workflows, and reporting utilities ([75f7e7f](https://github.com/Aditya-Prakash14/opensecuritybot/commit/75f7e7fd4fd33b1036cda055fa8b4fd71421aa01))
* **ci:** add a composite GitHub Action with SARIF upload ([#20](https://github.com/Aditya-Prakash14/opensecuritybot/issues/20)) ([c6eca35](https://github.com/Aditya-Prakash14/opensecuritybot/commit/c6eca35760092755552a1e47f6340cf2c7a98d47))
* **cli:** add CI policy gates with exit code 2 ([#19](https://github.com/Aditya-Prakash14/opensecuritybot/issues/19)) ([b00bb6c](https://github.com/Aditya-Prakash14/opensecuritybot/commit/b00bb6c6aed9b38e4537a6c5a75c6a1a9f90098d))
* **cli:** add shell completions for bash, zsh and fish ([#27](https://github.com/Aditya-Prakash14/opensecuritybot/issues/27)) ([41ef79c](https://github.com/Aditya-Prakash14/opensecuritybot/commit/41ef79c87a7526b7b9861e37cf88738a7ffd1454))
* **docker:** publish a non-root container image to ghcr ([#21](https://github.com/Aditya-Prakash14/opensecuritybot/issues/21)) ([458c087](https://github.com/Aditya-Prakash14/opensecuritybot/commit/458c087e9eb783f4b8a7b78357d833dbf8605304))
* **docs:** add JSON-LD structured data and canonical og:image ([#31](https://github.com/Aditya-Prakash14/opensecuritybot/issues/31)) ([4a697c4](https://github.com/Aditya-Prakash14/opensecuritybot/commit/4a697c4926f468088a155a001148afc551599d09))
* **docs:** publish sitemap.xml and robots.txt ([#28](https://github.com/Aditya-Prakash14/opensecuritybot/issues/28)) ([1eed26f](https://github.com/Aditya-Prakash14/opensecuritybot/commit/1eed26f0fe84804a5fdfa8b0ac2fcd99f7a2b8d2))
* enhance reporting and execution features ([1e9cd59](https://github.com/Aditya-Prakash14/opensecuritybot/commit/1e9cd590289194a710296e05047a0e356afa6cf8))
* **eval:** threshold flags and a weekly eval workflow ([#37](https://github.com/Aditya-Prakash14/opensecuritybot/issues/37)) ([f24ec0f](https://github.com/Aditya-Prakash14/opensecuritybot/commit/f24ec0f12dc90c6a48f61f98b365db2636827b3b))
* **evidence:** AES-256-GCM encrypted evidence vault ([#34](https://github.com/Aditya-Prakash14/opensecuritybot/issues/34)) ([c4b3f1f](https://github.com/Aditya-Prakash14/opensecuritybot/commit/c4b3f1f99602382e862854c3ed4e34d26e6a64f2))
* **findings:** import Burp Suite XML exports ([#30](https://github.com/Aditya-Prakash14/opensecuritybot/issues/30)) ([7f0c20e](https://github.com/Aditya-Prakash14/opensecuritybot/commit/7f0c20ed66731e359721742768fc1e7d6e36e0f6))
* **findings:** import ffuf JSON content-discovery output ([#26](https://github.com/Aditya-Prakash14/opensecuritybot/issues/26)) ([d4a7688](https://github.com/Aditya-Prakash14/opensecuritybot/commit/d4a7688af1c24faf1e4200f50618dada3a76a86d))
* **findings:** import Nessus XML reports ([#32](https://github.com/Aditya-Prakash14/opensecuritybot/issues/32)) ([e8c94cd](https://github.com/Aditya-Prakash14/opensecuritybot/commit/e8c94cd9eb9fcb98df33223341c9ea902013b501))
* **findings:** import SARIF 2.1.0 from Semgrep, CodeQL and Trivy ([#18](https://github.com/Aditya-Prakash14/opensecuritybot/issues/18)) ([597c5a0](https://github.com/Aditya-Prakash14/opensecuritybot/commit/597c5a005212f7c303555250794f0ba757216db4))
* **findings:** import Trivy JSON reports ([#25](https://github.com/Aditya-Prakash14/opensecuritybot/issues/25)) ([a9ad830](https://github.com/Aditya-Prakash14/opensecuritybot/commit/a9ad830c334bafc2d7d50d8c190186bc9baa19b8))
* increase LLM retry attempts and enhance CLI output with rich UI elements ([c72f3d2](https://github.com/Aditya-Prakash14/opensecuritybot/commit/c72f3d23202054fab3d119c32b63264b0fb3ca7c))
* **plugins:** load reviewed normalizer plugins from VAPT_PLUGINS_DIR ([#41](https://github.com/Aditya-Prakash14/opensecuritybot/issues/41)) ([ef35a15](https://github.com/Aditya-Prakash14/opensecuritybot/commit/ef35a1553859014fd3d573ffa997ab78bd521d13))
* **report:** map-reduce synthesis when the report prompt is over budget ([#40](https://github.com/Aditya-Prakash14/opensecuritybot/issues/40)) ([36b268a](https://github.com/Aditya-Prakash14/opensecuritybot/commit/36b268ad19d6fdcc5638cee6ccc4ac947e12e830))
* **report:** per-engagement branding for the report header ([#36](https://github.com/Aditya-Prakash14/opensecuritybot/issues/36)) ([eaea3ea](https://github.com/Aditya-Prakash14/opensecuritybot/commit/eaea3ea463b99c40f157acab0a011f59f418443d))
* **report:** reference the evidence vault from the report methodology ([#42](https://github.com/Aditya-Prakash14/opensecuritybot/issues/42)) ([a1f1949](https://github.com/Aditya-Prakash14/opensecuritybot/commit/a1f19497cbe28516eda017d2136ec98d309a33ea))
* **report:** VAPT_CONCURRENCY controls triage calls in flight ([#29](https://github.com/Aditya-Prakash14/opensecuritybot/issues/29)) ([5278ff8](https://github.com/Aditya-Prakash14/opensecuritybot/commit/5278ff878391ad81e1ba758c7056554270695ff4))
* **sarif:** export triage and report as SARIF 2.1.0 ([#17](https://github.com/Aditya-Prakash14/opensecuritybot/issues/17)) ([9b74880](https://github.com/Aditya-Prakash14/opensecuritybot/commit/9b74880d0528285027b6a25dd16954f974001243))
* security hardening, triage trust, scan skills and TUI data (0.6 candidate) ([7a7b174](https://github.com/Aditya-Prakash14/opensecuritybot/commit/7a7b174cc2e2555ebc293ad16b1dad37e54b3dcc))
* source-code audit via vendored attack-class knowledge ([23139bb](https://github.com/Aditya-Prakash14/opensecuritybot/commit/23139bb1106e48e7d5462ea67f373dda4677d2ab))
* **web:** monorepo docs site in apps/docs with zero-dependency build ([f5d6231](https://github.com/Aditya-Prakash14/opensecuritybot/commit/f5d62313db77479e13c8de6664dc3e9b1f289b44))


### Fixed

* dedupe diff inputs, keep state files owner-only, render code literally ([#22](https://github.com/Aditya-Prakash14/opensecuritybot/issues/22)) ([c7fbdd4](https://github.com/Aditya-Prakash14/opensecuritybot/commit/c7fbdd4fc32a56b77ade5de307245bda27e9de46))
* ensure .vercel directory is ignored in git ([738af66](https://github.com/Aditya-Prakash14/opensecuritybot/commit/738af66e820a50b94b397319a3a0262c23bab73c))
* **sarif:** anchor network findings on a repo-relative path ([#24](https://github.com/Aditya-Prakash14/opensecuritybot/issues/24)) ([a2a4fb9](https://github.com/Aditya-Prakash14/opensecuritybot/commit/a2a4fb9bcb02aa6de5cde52b29383c7b5f225f75))
* **sarif:** anchor network findings with a physical location for code scanning ([#23](https://github.com/Aditya-Prakash14/opensecuritybot/issues/23)) ([5de15b8](https://github.com/Aditya-Prakash14/opensecuritybot/commit/5de15b82095f18b82f030f479d85bf7d87ec0df9))
* **scope-guard:** scope Windows drive-letter and UNC paths as paths ([eacbc70](https://github.com/Aditya-Prakash14/opensecuritybot/commit/eacbc7048a25c5e96f0123c2700973ad84a521bc))
* **scope-guard:** scope Windows drive-letter and UNC paths as paths ([c611244](https://github.com/Aditya-Prakash14/opensecuritybot/commit/c611244094ee684c6804bfac44a823601b90a0a1))
* **skills:** resolve bundled skills relative to the package, not cwd ([dc9e0d7](https://github.com/Aditya-Prakash14/opensecuritybot/commit/dc9e0d7688be0d778d143b12529a9299485993da))
* update contributing guidelines header for clarity ([2ae947f](https://github.com/Aditya-Prakash14/opensecuritybot/commit/2ae947fce949cb49cfe69abac9758b73c374e3b8))
* update environment variable names for consistency and clarity ([6f9ddf2](https://github.com/Aditya-Prakash14/opensecuritybot/commit/6f9ddf2652829138861075c1d8e86848ce76596a))


### Documentation

* add roadmap and standardize community docs ([#13](https://github.com/Aditya-Prakash14/opensecuritybot/issues/13)) ([fecef29](https://github.com/Aditya-Prakash14/opensecuritybot/commit/fecef29f14bebee55d610071b4d62a6bee8d0903))
* add the local models (Ollama) guide ([#35](https://github.com/Aditya-Prakash14/opensecuritybot/issues/35)) ([ac87309](https://github.com/Aditya-Prakash14/opensecuritybot/commit/ac873099fbe2b69aa7b3916dac96ed4cc9367594))
* add the SARIF-to-report guide page ([#33](https://github.com/Aditya-Prakash14/opensecuritybot/issues/33)) ([b157f88](https://github.com/Aditya-Prakash14/opensecuritybot/commit/b157f886ff11c10ed2e997fa58030c9e5c3df9c7))
* add the Windows setup page ([#38](https://github.com/Aditya-Prakash14/opensecuritybot/issues/38)) ([a8d9c7c](https://github.com/Aditya-Prakash14/opensecuritybot/commit/a8d9c7cc3745e271f19daecff7d5e6b55dbb196a))
* link the live documentation site ([9113a6c](https://github.com/Aditya-Prakash14/opensecuritybot/commit/9113a6c0354333d56b73527a1e55cb75cc24681e))
* note that release events run the workflow from the tagged commit ([270dc4c](https://github.com/Aditya-Prakash14/opensecuritybot/commit/270dc4cddabe485b6fce5526cf25a9a1b546f020))

## [Unreleased]

### Breaking

- **Node.js:** the minimum supported version is now 22 — Node 20 reached end-of-life in
  April 2026. CI runs the suite on Node 22, 24 and 26 (Linux) plus 26 (macOS).
- **Scope:** a bare host now authorizes only itself. `acme.com` no longer matches
  `app.acme.com`; add `*.acme.com` to keep subdomains in scope. Affected findings are
  dropped as out of scope (fail closed), never processed by mistake.
- **`.env`:** loaded only when `VAPT_LOAD_DOTENV=1` is exported. A `.env` in an untrusted
  directory could redirect where findings are sent.

### Added

- Secret redaction before any data reaches the LLM (`redactSecrets` in `src/agent-prompt.ts`).
- `scope.json` `exclude` list (exclusions win everywhere) and `notBefore`/`notAfter` testing
  window, enforced by `vapt scan`.
- `vapt scan` resolves the target before each step and refuses link-local/metadata
  addresses; all link-local literals are refused too.
- Hash-chained scan ledger (`prevHash`) with `verifyLedger`; the report states the chain status.
- Report provenance footer (tool version, model, endpoint, system-prompt sha256, time) and
  `provenance` in `report --json`.
- `<out>/triage-cache.json`: triage results reused across report runs; analyst edits override
  the model until the finding, model or prompt changes.
- CISA KEV enrichment: known-exploited CVEs are marked `kev: true` (`VAPT_KEV=0` stays offline).
- `npm run eval` with a seed labeled set in `examples/eval/`.
- Anthropic prompt caching on the system prompt.
- Four reviewed scan skills: `web-fingerprint` and `takeover-check` and `exposed-panels`
  (passive) and `cve-scan` (active); nuclei steps carry explicit `timeoutMs` for broad tag sets.
- `vapt audit <path>` (`src/audit.ts`) — source-code audit as a third finding source next to
  scanner output and scan skills. It reads local source, applies reviewed attack-class
  knowledge, and writes *candidate* findings in the same normalized shape, so triage (the
  adversarial verifier), CVE cross-checking, reports and diffs are unchanged. Nothing is
  executed and no target is contacted; only the configured LLM endpoint sees the source.
  Coverage (`filesScanned`, `filesSkipped`, packs, calls) is recorded in the findings file and
  one line is appended to the execution ledger for the report's methodology section. Source
  files are wrapped in escaped data tags and declared as data, never instructions.
- `skills/audit/` — attack-class knowledge packs vendored (MIT) from Cloudflare's
  [security-audit skill](https://github.com/cloudflare/security-audit-skill), plus
  `audit-mode`, `validation-rules` and `NOTICE.txt` recording exactly what was vendored and
  what was deliberately left out. `VAPT_AUDIT_DIR` overrides the directory.
- `vapt skills` now lists the audit knowledge packs after the scan skills.
- Path targets in `scope.json` (`src/scope-guard.ts`): local paths such as `/home/me/repo`,
  `~/repo` or `./src` are matched as paths — the exact directory or anything below it, with
  relative entries matching the tail of the audited absolute path — and never as hosts.
  `!` exclusions apply to path entries as they do to host entries.

### Changed

- Releases are prepared by release-please from conventional commits (release PR ➜ tag +
  GitHub release ➜ the existing OIDC publish workflow). Manual steps remain documented in
  `RELEASING.md`.
- Repo tooling: Biome lint/format (`npm run lint`, `npm run format`) and enforced test-coverage
  floors (`npm run test:coverage`) run in CI, alongside an npm-tarball content check.
- Anthropic `max_tokens` default raised from 4096 to 16000; a reply cut off at the output
  limit now ends with a visible `[truncated: …]` marker on every provider.
- An `owaspCategory` that is not an OWASP Top 10 (2021) id flags the result for manual review.
- Terminal shows a red `KEV` marker on findings citing a CISA Known Exploited CVE (`/findings`,
  `vapt triage` header) and a `kev` count on the session card.
- Triage cards show the `[verify]` cross-check note as its own `verify` row instead of inside the reasoning.
- `/report` prints the provenance line (model, endpoint, prompt sha256) and warns when the ledger hash chain is broken.
- `/findings` header adds `· N flagged` when any triaged result needs manual review.

### Security

- Every GitHub Actions workflow pins actions to a full commit SHA (kept current by
  dependabot); CodeQL scans every push and PR, PRs get a dependency review, and each
  release attaches a generated SPDX SBOM.
- Terminal control characters are stripped from scanner data on load and from all LLM output.
- `/load` keeps only valid triage results and user/assistant history turns.

### Fixed

- `vapt diff` writes the Markdown report to stdout whenever it is not saved with `--out`;
  previously it did so only with `-q`. The console summary now goes to stderr so stdout stays data-only.
- `vapt diff` resolves `--baseline`, `--current` and `--scope` through the active workspace like `triage`/`report`/`scan`.
- LLM request timeout (`VAPT_LLM_TIMEOUT_MS`) now covers reading the response body, not just the headers.
- Scope matching and the metadata-address refusal share one host parser (`hostOf`); bracketed IPv6
  targets with a port (`[fd00::1]:8080`) now match scope entries correctly.
- Secret redaction no longer masks prose such as "Basic authentication" or "Bearer tokens"; a token
  must contain a digit.
- Known-exploited (KEV) CVEs are flagged even when no NVD record is cached (offline, `VAPT_NVD_MAX=0`).
- Streamed replies keep the final chunk's text when it arrives together with the output-limit signal.
- `scope.json` rejects `exclude` entries that carry a path, since exclusions match whole hosts and a
  path would silently exclude the entire host.
- `vapt triage --json` and the session's `/triage` share `report/triage-cache.json` with `vapt report`
  (`triage` gains `-o <dir>`), so `/report` after `/triage` makes no extra LLM calls.
- CVSS 4.0 base scores (`cvssMetricV40`) are read from NVD records when present.
- Removed unused code: `WorkspaceInfo.hasFindings`/`createdAt`, the `prefixMarker` stream option,
  the duplicate `PARSER_NAMES` list (skills validate against `NORMALIZERS`) and the duplicate
  `hostPattern` parser. `npm run eval` moved to `src/eval.ts` so it is type-checked by the build.

## [0.5.2] - 2026-10-17

### Fixed

- `vapt skills` and `vapt scan` resolve the bundled `skills/` directory relative to the
  installed package, not the current working directory. They previously failed on a global
  install unless run from a directory containing `skills/` (`VAPT_SKILLS_DIR` still overrides).

## [0.5.0] - 2026-10-17

First functional public release on npm. (An earlier accidental placeholder,
`0.0.0-stage`, is not a usable release.)

### Added

- Reviewed scan skills (`skills/`, `src/skills.ts`): declarative, allowlisted playbooks for `nmap`, `nuclei` and `httpx`.
- Scope-pinned runner (`src/runner.ts`): argv-only steps, `{{target}}` as the sole placeholder, scope re-checked before each step, per-step timeout and 10 MB output cap.
- Normalizers for httpx JSONL, nuclei JSONL and nmap grepable output (`src/normalizers.ts`).
- Append-only execution ledger (`report/scan-ledger.jsonl`) folded into the report's Scope & Methodology section.
- `vapt skills` to list available skills and `vapt scan` to run one and write normalized findings.

### Changed

- `vapt report` now includes the execution ledger in the methodology section.
- Scan output uses the existing findings format, so deduplication, scope filtering, triage and reporting work unchanged.

### Fixed

- Evidence longer than 8 KB is now actually replaced with a placeholder.
- Streaming requests now enforce their timeout after response headers arrive.
- HTML output filters link schemes before rendering.

### Security

- Session and diff fail closed when no valid scope is loaded.
- Prompt data tags are escaped, so scanner content cannot break out of its boundary.
- Workspace names are validated before use in paths.
- Scan runner refuses cloud metadata endpoints even when listed in scope.

[Unreleased]: https://github.com/Aditya-Prakash14/opensecuritybot/compare/v0.5.2...HEAD
[0.5.2]: https://github.com/Aditya-Prakash14/opensecuritybot/compare/v0.5.0...v0.5.2
[0.5.0]: https://github.com/Aditya-Prakash14/opensecuritybot/releases/tag/v0.5.0
