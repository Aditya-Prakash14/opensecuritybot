---
title: From a SARIF log to a report
description: Turn any SARIF 2.1.0 log (Semgrep, CodeQL, Trivy, DAST tools) into scope-filtered triage and a client-ready VAPT report — then back out to GitHub code scanning.
---

Every scanner speaks SARIF. opensecuritybot reads it natively: point `-f` at a `.sarif` file and the same triage, verification and reporting pipeline runs. This is the end-to-end walkthrough.

## 1. Produce a SARIF log

```sh
semgrep --sarif -o semgrep.sarif
codeql database analyze acme-db --format=sarif-latest --output=codeql.sarif github-security-and-quality.qls
trivy fs --format sarif -o trivy.sarif .
```

## 2. Confirm scope

Code findings are scoped as paths, like `vapt audit` targets:

```json
{
  "engagement": "Acme repo review",
  "targets": ["./src", "./infra"]
}
```

Relative paths inside the SARIF log resolve against the directory you run `vapt` from — that is how Semgrep and CodeQL emit them when run from a repository root. `file://` URIs, Windows paths and URL-shaped results from DAST tools are handled too: network findings match by host as usual. Anything outside `scope.json` is dropped before an LLM call.

## 3. Triage and report

```sh
vapt triage -f semgrep.sarif -s scope.json
vapt report -f semgrep.sarif -s scope.json --html -o report/
```

The import mapping, per result:

| SARIF | Normalized finding |
| --- | --- |
| `ruleId` (also inline rules and rule extensions) | rule / `template_id` |
| `message.text` | title, full text as description |
| `level`, or numeric `security-severity` (≥ 9 critical, ≥ 7 high, ≥ 4 medium, > 0 low) | severity |
| `physicalLocation` file and line | path target + `raw.line` |
| `logicalLocations`, `properties.url` | URL target |
| `partialFingerprints` | stable `SARIF-…` finding id |
| rule/result `tags` shaped like CVEs | `cve[]` |

Results with `kind: "pass"` and results without any usable location are skipped; a log whose results are *all* unusable fails loudly instead of loading zero findings.

## 4. Combine scanners

```sh
vapt triage -f semgrep.sarif,trivy.sarif -s scope.json
```

Findings from different producers are deduplicated on target + CVE/title before triage, and the scanner names are merged in the report.

## 5. Back to GitHub code scanning

```sh
vapt triage -f semgrep.sarif -s scope.json --sarif --fail-on high > vapt.sarif
```

`--sarif` writes a SARIF 2.1.0 log of the triage run: one rule per template, triage verdict, confidence, adjusted severity and OWASP category as result properties, and a stable `partialFingerprints` hash so re-uploads update alerts instead of duplicating them. `--fail-on high` turns the same run into a CI gate — exit `2` on a policy violation, `1` on a processing failure, `0` otherwise.

The composite GitHub Action wraps all of this into one step; see [CI (GitHub Actions)](../ci/).

## Reference

- Supported formats beyond SARIF: OWASP ZAP, Burp, Nessus, Trivy JSON, ffuf and Nuclei JSONL — see the [CLI reference](../cli-reference/).
- Severity round-trips predictably: import maps `error`/`warning`/`note` to high/medium/low (a numeric `security-severity` wins when present); export maps critical/high → `error`, medium → `warning`, low/info → `note`.
