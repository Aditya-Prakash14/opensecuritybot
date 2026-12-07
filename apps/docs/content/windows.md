---
title: Windows setup
description: Install and run vapt on Windows — Node, scope paths, PowerShell environment variables, scanner tooling and the Docker alternative.
---

Everything in opensecuritybot is plain Node.js, so Windows works out of the box once Node and the scanner tooling are in place. These are the platform-specific notes.

## Requirements

- Node.js ≥ 22: `winget install OpenJS.NodeJS.LTS`, or the installer from nodejs.org.
- PowerShell (any recent version) or Windows Terminal.

## Install

```powershell
npm install -g opensecuritybot
vapt setup
```

The setup wizard saves to `%USERPROFILE%\.config\vapt\config.json` (owner-only), the same layout as on Unix. Environment variables also work — `$env:` scopes them to the current session, `setx` persists them for new shells:

```powershell
$env:VAPT_LLM_BASE_URL = "https://api.openai.com/v1"
$env:VAPT_LLM_MODEL = "gpt-4.1-mini"
$env:VAPT_LLM_API_KEY = "sk-..."
vapt triage -f findings.json -s scope.json
```

## Paths and scope.json

- Scope targets and findings accept both separators: `C:/work/acme/src` and `C:\work\acme\src` are the same path. UNC shares (`\\server\share\src`) work too.
- Inside JSON, prefer forward slashes (`"C:/work/acme/src"`). A literal backslash must be doubled (`"C:\\work\\acme\\src"`), which is easy to get wrong.
- `vapt audit` prints the exact resolved path to add to `scope.json` — copy it as printed.

## Scanner tooling

Scan skills need `nmap`, `nuclei` or `httpx` on `PATH`:

```powershell
winget install Insecure.Nmap
scoop install nuclei
go install github.com/projectdiscovery/httpx/cmd/httpx@latest   # then add %USERPROFILE%\go\bin to PATH
```

Findings produced by tools running under WSL work identically — just point `-f` at the file.

## Docker Desktop alternative

No local Node install needed:

```powershell
docker run --rm -v "${PWD}:/work" `
  -e VAPT_LLM_BASE_URL=https://api.openai.com/v1 `
  -e VAPT_LLM_MODEL=gpt-4.1-mini `
  -e VAPT_LLM_API_KEY=$env:VAPT_LLM_API_KEY `
  ghcr.io/aditya-prakash14/opensecuritybot triage -f findings.json -s scope.json
```

## Not available on Windows

`vapt completions` prints bash, zsh and fish scripts only — PowerShell completions are not generated. Everything else (triage, report, diff, scan, audit, evidence, workspaces) is platform-independent.
