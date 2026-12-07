#!/usr/bin/env node
/**
 * Deterministic OpenAI-compatible endpoint for the action dogfood workflow.
 * The dogfood run exercises the action plumbing, not triage quality, so no API key
 * is needed. Listens on 127.0.0.1:8787 (override with STUB_PORT).
 */

import { createServer } from "node:http";

const TRIAGE = {
  findingId: "stub",
  triage: { isLikelyTruePositive: true, reasoning: "dogfood stub", adjustedSeverity: "low", owaspCategory: "A01:2021" },
  explanation: "Deterministic dogfood triage result.",
  remediation: { summary: "No action needed for the stub", steps: ["Replace the stub with a real provider"], references: [] },
  confidence: "high",
  flaggedForManualReview: false,
};

createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/health") {
    res.end("ok");
    return;
  }
  let body = "";
  for await (const chunk of req) body += chunk;
  const content = body.includes("Compose the full VAPT report") ? "# Dogfood report" : JSON.stringify(TRIAGE);
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify({ choices: [{ message: { content }, finish_reason: "stop" }] }));
}).listen(Number(process.env.STUB_PORT ?? 8787), "127.0.0.1", () => console.error("stub LLM listening on 127.0.0.1:8787"));
