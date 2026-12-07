---
title: CI (GitHub Actions)
description: Run triage in GitHub Actions, gate the build on severity, and upload SARIF to code scanning.
---

The composite action runs `vapt triage` with your findings and scope, optionally fails the
job on a severity threshold, and uploads the SARIF log to GitHub code scanning. It needs a
model provider — pass the same environment variables you use locally.

## Copy-paste workflow

```yaml
name: Security triage

on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  security-events: write # required by upload-sarif

jobs:
  triage:
    runs-on: ubuntu-latest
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

The job fails with exit code `2` when a finding is at or above `fail-on`, using the
triage-adjusted severity. Set `fail-on: ""` to always pass. A processing failure (no
in-scope findings, unreadable file, provider error) exits `1`; a failed run never uploads
an empty SARIF file and never hides behind a policy pass.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `findings` | `findings.json` | findings file: JSON, JSONL, ZAP JSON or SARIF 2.1.0 |
| `scope` | `scope.json` | confirmed scope; out-of-scope findings are dropped before any LLM call |
| `fail-on` | `high` | fail when a finding is at/above this severity; empty disables the gate |
| `sarif` | `true` | write SARIF 2.1.0 and upload it to code scanning |
| `args` | — | extra `vapt triage` arguments, e.g. `--fail-on-unverified` |

## Behavior

- The action uses a locally installed `opensecuritybot` (`node_modules/opensecuritybot`) when
  present, so a pinned devDependency wins; otherwise it runs the latest release from npm.
- Triage chrome and the `policy:` line go to the job log on stderr; the SARIF log is the
  artifact. Findings outside `scope.json` are skipped, never triaged.
- Upload uses `category: opensecuritybot`, so alerts update in place on every run thanks to
  the stable partial fingerprints in the SARIF log.
- `args: --fail-on-unverified` also fails on triage output that cites a CVE the local cache
  cannot confirm (or otherwise needs manual review).

```yaml
      - uses: Aditya-Prakash14/opensecuritybot@v0.7.0
        with:
          findings: findings.json
          scope: scope.json
          fail-on: critical
          args: --fail-on-unverified
```

## Without code scanning

Set `sarif: "false"`; triage streams its Markdown cards to the job log and still enforces
`fail-on`. This is useful on private repositories without code scanning enabled.

```yaml
      - uses: Aditya-Prakash14/opensecuritybot@v0.7.0
        with:
          sarif: "false"
          fail-on: high
```

The equivalent command is `vapt triage -f findings.json -s scope.json --sarif --fail-on high`.
Reading SARIF from other scanners instead? See [From a SARIF log](../sarif-to-vapt-report/).
See the [CLI reference](../cli-reference/) for the full exit-code contract and the
[Reports](../reports/) guide for the human-facing deliverable.
