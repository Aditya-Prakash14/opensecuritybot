import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { addEvidence, loadEvidence, openEvidence, sealEvidence, summarizeEvidence, verifyEvidence } from "../src/evidence.js";

const tmp = (): string => mkdtempSync(join(tmpdir(), "vapt-evidence-"));

test("evidence: seal/open round-trips and rejects any tampering", () => {
  const key = Buffer.alloc(32, 7);
  const sealed = sealEvidence(key, Buffer.from("secret evidence"));
  assert.deepEqual(openEvidence(key, sealed), Buffer.from("secret evidence"));

  const tampered = Buffer.from(sealed);
  tampered[tampered.length - 1]! ^= 0xff;
  assert.throws(() => openEvidence(key, tampered));
  assert.throws(() => openEvidence(Buffer.alloc(32, 8), sealed), "a wrong key must not open");
  assert.throws(() => openEvidence(key, sealed.subarray(0, 20)), /truncated/);
});

test("evidence: add, list, verify, and tamper detection", { skip: process.platform === "win32" }, () => {
  const store = join(tmp(), "vault");
  const dir = tmp();
  const f1 = join(dir, "nmap.txt");
  const f2 = join(dir, "zap.json");
  writeFileSync(f1, "nmap output");
  writeFileSync(f2, '{"site":[]}');

  const entries = addEvidence("acme", [f1, f2], store);
  assert.equal(entries.length, 2);
  assert.equal(entries[0]!.name, "nmap.txt");
  assert.equal(entries[0]!.bytes, 11);
  assert.match(entries[0]!.id, /^ev-[0-9a-f]{12}$/);

  const dirPath = join(store, "acme");
  assert.equal(statSync(join(dirPath, "key.bin")).mode & 0o777, 0o600, "key is owner-only");
  assert.equal(statSync(join(dirPath, `${entries[0]!.id}.bin`)).mode & 0o777, 0o600, "ciphertext is owner-only");
  assert.ok(!readFileSync(join(dirPath, `${entries[0]!.id}.bin`)).includes(Buffer.from("nmap output")), "ciphertext hides the plaintext");

  const listed = loadEvidence("acme", store);
  assert.equal(listed.length, 2);
  assert.deepEqual(
    listed.map((e) => e.name),
    ["nmap.txt", "zap.json"],
  );

  const verified = verifyEvidence("acme", store);
  assert.equal(verified.chain, "intact");
  assert.ok(
    verified.entries.every((e) => e.ok),
    JSON.stringify(verified.entries),
  );

  // tampered ciphertext: GCM fails for that entry, the manifest chain stays intact
  const bin = join(dirPath, `${entries[1]!.id}.bin`);
  const raw = Buffer.from(readFileSync(bin));
  raw[raw.length - 1]! ^= 0xff;
  writeFileSync(bin, raw);
  const afterCipher = verifyEvidence("acme", store);
  assert.equal(afterCipher.chain, "intact");
  assert.equal(afterCipher.entries[0]!.ok, true);
  assert.equal(afterCipher.entries[1]!.ok, false);

  // tampered manifest: the chain catches a rewritten line
  const manifest = join(dirPath, "manifest.jsonl");
  const lines = readFileSync(manifest, "utf8").split("\n");
  lines[0] = lines[0]!.replace('"nmap.txt"', '"rewritten.txt"');
  writeFileSync(manifest, lines.join("\n"));
  assert.equal(verifyEvidence("acme", store).chain, "broken at line 2");

  // a missing key is an explicit failure per entry, never a silent pass
  rmSync(join(dirPath, "key.bin"));
  const noKey = verifyEvidence("acme", store);
  assert.ok(noKey.entries.every((e) => !e.ok && /no key/.test(e.detail)));
});

test("evidence: invalid engagement names are rejected", () => {
  assert.throws(() => addEvidence("../escape", ["x"], join(tmp(), "vault")), /invalid engagement name/);
  assert.throws(() => addEvidence(".hidden", ["x"], join(tmp(), "vault")), /invalid engagement name/);
});

test("evidence: summarizeEvidence reports ids and chain state, empty when no vault", () => {
  const store = join(tmp(), "vault");
  assert.equal(summarizeEvidence("none", store), "");
  assert.equal(summarizeEvidence("../escape", store), "", "invalid names simply have no vault");

  const dir = tmp();
  const f = join(dir, "evidence.txt");
  writeFileSync(f, "payload");
  const f2 = join(dir, "evidence-2.txt");
  writeFileSync(f2, "payload 2");
  addEvidence("acme", [f, f2], store);
  const summary = summarizeEvidence("acme", store);
  assert.match(summary, /Evidence vault "acme": 2 sealed file\(s\), manifest chain intact/);
  assert.match(summary, /ev-[0-9a-f]{12}/);
  assert.match(summary, /vapt evidence verify -e acme/);

  const manifest = join(store, "acme", "manifest.jsonl");
  const lines = readFileSync(manifest, "utf8").split("\n");
  lines[0] = lines[0]!.replace('"evidence.txt"', '"rewritten.txt"');
  writeFileSync(manifest, lines.join("\n"));
  assert.match(summarizeEvidence("acme", store), /manifest chain broken at line 2/);
});

test("evidence cli: add, list and verify against a temp store", () => {
  const store = join(tmp(), "vault");
  const file = join(tmp(), "evidence.txt");
  writeFileSync(file, "cli evidence");
  const run = (...args: string[]) =>
    spawnSync(process.execPath, ["--import", "tsx", "src/cli.ts", "evidence", ...args, "--store", store, "-e", "cli"], {
      cwd: process.cwd(),
      encoding: "utf8",
    });

  const add = run("add", file);
  assert.equal(add.status, 0, add.stderr);
  assert.match(add.stderr, /sealed ev-[0-9a-f]{12} — evidence\.txt/);

  const list = run("list");
  assert.equal(list.status, 0, list.stderr);
  assert.match(list.stdout, /evidence\.txt/);

  const verify = run("verify");
  assert.equal(verify.status, 0, verify.stderr);
  assert.match(verify.stdout, /chain\s+intact/);
  assert.match(verify.stdout, /verified 1 entry/);
});
