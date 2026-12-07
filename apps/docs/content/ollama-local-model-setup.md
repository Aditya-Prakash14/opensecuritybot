---
title: Local models with Ollama
description: Run opensecuritybot fully offline — Ollama as the provider, model picks that survive strict JSON output, and tuning for slow GPUs.
---

With a local model, nothing leaves the machine: findings, evidence and reports stay on your hardware. opensecuritybot speaks any OpenAI-compatible API, and Ollama serves one.

## 1. Serve a model

```sh
curl -fsSL https://ollama.com/install.sh | sh   # or the desktop installer
ollama pull qwen2.5-coder:14b                   # ~9 GB at Q4
ollama serve                                    # usually already running
```

Ollama exposes the API at `http://localhost:11434/v1`.

## 2. Point vapt at it

```sh
export VAPT_LLM_BASE_URL=http://localhost:11434/v1
export VAPT_LLM_MODEL=qwen2.5-coder:14b
export VAPT_LLM_TIMEOUT_MS=600000    # slow first token on CPU or partial offload
vapt triage -f findings.json -s scope.json
```

No API key is needed: when `VAPT_LLM_API_KEY` is unset, no authorization header is sent. `vapt setup` works too — choose **Custom**, paste the base URL, and enter the model id.

Running vapt in Docker and Ollama on the host? Use `http://host.docker.internal:11434/v1` on macOS/Windows, or the host's IP on Linux.

## 3. Choosing a model

Triage asks for strict JSON plus prose, and small models slip. Rules of thumb:

- **≥ 8B parameters.** 14B coder models are the sweet spot for 12–16 GB of VRAM; 7–8B works for triage on simple findings.
- **Context ≥ 16k.** The system prompt is ~1.2k tokens and evidence can reach 8 KB per finding.
- **Instruct/coder variants** over base models.

Keep `VAPT_CONCURRENCY=1` for local servers — a local runtime handles one request at a time, so 4 in flight only inflates latency and timeout risk. Raise `VAPT_LLM_TIMEOUT_MS` when the first token is slow.

## 4. What to expect

Every reply passes the same deterministic verify step as a frontier model: schema validation with one repair pass, and every cited CVE cross-checked against your cache. Local models get flagged for manual review more often — that flag is honest output, not a failure. Before trusting a model on client work, compare its verdicts against a model you trust on findings you have already labeled.

Cost is zero per token, and triage prompt caching (an Anthropic feature) does not apply. On CPU-only machines budget minutes per finding; for a full engagement, many teams triage with a mid-tier API model and use the local model for re-runs and sensitive findings.
