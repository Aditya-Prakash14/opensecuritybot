# Contributing to opensecuritybot (VAPT-Agent)

Thanks for helping improve opensecuritybot. This guide covers the setup, checks and
conventions a pull request needs to land.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Security
issues must be reported privately as described in [SECURITY.md](SECURITY.md) — never in a
public issue.

## Ways to contribute

- **Report a bug** — use the [bug report](https://github.com/Aditya-Prakash14/opensecuritybot/issues/new?template=bug.yml)
  template. Include the exact command, `vapt --version`, and a minimal reproduction built
  from synthetic data.
- **Request a feature** — check the [roadmap](ROADMAP.md) first, then open a
  [feature request](https://github.com/Aditya-Prakash14/opensecuritybot/issues/new?template=feature.yml).
- **Improve the docs** — guides live in `apps/docs/content/*.md`; the README and docs site
  are part of the product.
- **Send code** — comment on an issue before starting a large change so the design can be
  agreed on first.

## Development setup

**Prerequisites:** Node.js >= 22 (CI tests 22, 24 and 26) and npm >= 9.

```sh
git clone https://github.com/Aditya-Prakash14/opensecuritybot.git
cd opensecuritybot
npm install
```

Run the CLI from source:

```sh
npm run dev -- --help
npm run dev -- triage -f examples/findings.json -s examples/scope.json -c examples/cve-cache
```

## Checks before opening a PR

```sh
npm run build          # type-check with tsc
npm run lint           # Biome formatting + lint
npm test               # test suite (node:test)
npm run test:coverage  # same suite with the coverage floors CI enforces
npm run docs:build     # only if you changed apps/docs/
```

All of these must pass. CI runs the suite on Node 22, 24 and 26 (Linux), Node 26 (macOS)
and Node 24 (Windows), and enforces the coverage floors on Linux.

## Architecture & code principles

- **Zero-Dependency Philosophy**: Keep **runtime** dependencies minimal. Aside from
  `commander`, core features (ANSI formatting, HTTP streaming, IP parsing, markdown
  generation) use standard Node.js APIs. Dev tooling (TypeScript, tsx, Biome) is exempt.
- **Safety First**:
  - All scanner findings must pass through `scope-guard.ts` before reaching the LLM
    reasoning layer.
  - Never emit exploit payloads or credentials in triage/report outputs.
  - LLM inputs and CVE references must be validated by `verify.ts`.
- **Config & Secrets**:
  - Configuration files (`config.json`) must remain owner-read/write only (`0600`).
  - Never commit API keys or authorized engagement scope data to version control.

## Commits and pull requests

1. Create a feature branch from `main`:
   ```sh
   git checkout -b feat/my-new-feature
   ```
2. Commit with a conventional message (`feat:`, `fix:`, `docs:`, `ci:`, …) —
   release-please turns these into changelog entries and version bumps:
   ```sh
   git commit -m "feat(scope): add support for IPv6 CIDR masking"
   ```
3. Push to your fork and open a PR against `main`. Fill in the PR template, link the issue
   it closes, and keep the change focused.
4. A maintainer reviews the PR; green CI and one approval are required to merge. Changes to
   the trust boundary (`src/scope-guard.ts`, `src/runner.ts`, `src/agent-prompt.ts`) get
   extra review.

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).
