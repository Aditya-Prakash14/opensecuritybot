import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { configDir } from "./config.js";
import { verifyLedger } from "./ledger.js";

/**
 * Encrypted evidence vault. Files are sealed with AES-256-GCM under a per-engagement
 * key (random, never derived) and recorded in a hash-chained manifest, mirroring
 * `scan-ledger.jsonl`: an edited or inserted manifest line breaks the chain, and any
 * ciphertext change fails the GCM tag. Keys and entries are owner-only on disk.
 */

export interface EvidenceEntry {
  id: string;
  name: string; // original file name
  bytes: number; // plaintext size
  sha256: string; // plaintext sha256, for integrity independent of the key
  addedAt: string;
  prevHash?: string | null; // sha256 of the previous raw manifest line
}

export interface EvidenceVerification {
  chain: string; // "intact", "unchained" or "broken at line N"
  entries: Array<{ id: string; name: string; ok: boolean; detail: string }>;
}

const KEY_BYTES = 32;
const sha256 = (data: Buffer | string): string => createHash("sha256").update(data).digest("hex");
const entryPath = (dir: string, id: string): string => join(dir, `${id}.bin`);
const manifestPath = (dir: string): string => join(dir, "manifest.jsonl");
const keyPath = (dir: string): string => join(dir, "key.bin");

function root(store?: string): string {
  return store ?? process.env.VAPT_EVIDENCE_DIR ?? join(configDir(), "evidence");
}

/** Engagement directories are plain names: no separators, no dot-dot. */
function dirFor(engagement: string, store?: string): string {
  if (!/^[A-Za-z0-9._-]+$/.test(engagement) || engagement.startsWith(".")) {
    throw new Error(`invalid engagement name "${engagement}" — letters, digits, dot, underscore and dash only`);
  }
  return join(root(store), engagement);
}

function readKey(dir: string, create: boolean): Buffer | null {
  let key: Buffer;
  try {
    key = readFileSync(keyPath(dir));
  } catch {
    if (!create) return null;
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    key = randomBytes(KEY_BYTES);
    writeFileSync(keyPath(dir), key, { mode: 0o600 });
    return key;
  }
  if (key.length !== KEY_BYTES) throw new Error(`evidence key at ${keyPath(dir)} is corrupt (${key.length} bytes, expected ${KEY_BYTES})`);
  return key;
}

/** AES-256-GCM: iv | auth tag | ciphertext. Opening throws when anything was modified. */
export function sealEvidence(key: Buffer, plaintext: Buffer): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]);
}

export function openEvidence(key: Buffer, sealed: Buffer): Buffer {
  if (sealed.length < 28) throw new Error("sealed evidence is truncated");
  const decipher = createDecipheriv("aes-256-gcm", key, sealed.subarray(0, 12));
  decipher.setAuthTag(sealed.subarray(12, 28));
  return Buffer.concat([decipher.update(sealed.subarray(28)), decipher.final()]);
}

function rawLines(path: string): string[] {
  try {
    return readFileSync(path, "utf8")
      .split("\n")
      .filter((l) => l.trim());
  } catch {
    return [];
  }
}

/** Seal every file into the engagement store; returns the manifest entries in order. */
export function addEvidence(engagement: string, files: string[], store?: string): EvidenceEntry[] {
  const dir = dirFor(engagement, store);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const key = readKey(dir, true)!;
  const manifest = manifestPath(dir);
  const entries: EvidenceEntry[] = [];

  for (const file of files) {
    let plaintext: Buffer;
    try {
      plaintext = readFileSync(file);
    } catch (e) {
      throw new Error(`${file}: not readable (${(e as Error).message})`);
    }
    const id = `ev-${randomBytes(6).toString("hex")}`;
    writeFileSync(entryPath(dir, id), sealEvidence(key, plaintext), { mode: 0o600 });
    const last = rawLines(manifest).at(-1);
    const entry: EvidenceEntry = {
      id,
      name: basename(file),
      bytes: plaintext.length,
      sha256: sha256(plaintext),
      addedAt: new Date().toISOString(),
      prevHash: last === undefined ? null : sha256(last),
    };
    appendFileSync(manifest, `${JSON.stringify(entry)}\n`);
    entries.push(entry);
  }
  return entries;
}

/** Manifest entries in add order; an absent manifest is an empty vault, malformed lines are skipped. */
export function loadEvidence(engagement: string, store?: string): EvidenceEntry[] {
  const entries: EvidenceEntry[] = [];
  for (const line of rawLines(manifestPath(dirFor(engagement, store)))) {
    try {
      const parsed = JSON.parse(line) as EvidenceEntry;
      if (typeof parsed?.id === "string" && typeof parsed?.name === "string" && typeof parsed?.sha256 === "string") entries.push(parsed);
    } catch {
      /* skip malformed line, keep the rest of the evidence trail */
    }
  }
  return entries;
}

/**
 * One methodology bullet for the engagement's vault — sealed-entry count, manifest chain
 * state and entry ids — or "" when the engagement has no vault yet. `vapt report` folds
 * this into the methodology section so the deliverable references real evidence.
 */
export function summarizeEvidence(engagement: string, store?: string): string {
  let dir: string;
  try {
    dir = dirFor(engagement, store);
  } catch {
    return ""; // an invalid engagement name simply has no vault
  }
  const entries = loadEvidence(engagement, store);
  if (entries.length === 0) return "";
  const chain = verifyLedger(manifestPath(dir));
  const ids = entries.slice(0, 20).map((e) => e.id);
  const more = entries.length > ids.length ? ` … and ${entries.length - ids.length} more` : "";
  return `Evidence vault "${engagement}": ${entries.length} sealed file(s), manifest chain ${chain} — ids: ${ids.join(", ")}${more}. Evidence is held in the access-controlled vault; \`vapt evidence verify -e ${engagement}\` re-checks it.`;
}

/**
 * Check the manifest chain ("intact"/"broken at line N"/"unchained") and re-open every
 * entry: the GCM tag must verify and the plaintext must hash to the recorded value.
 */
export function verifyEvidence(engagement: string, store?: string): EvidenceVerification {
  const dir = dirFor(engagement, store);
  const chain = verifyLedger(manifestPath(dir));
  const key = readKey(dir, false);
  const entries = loadEvidence(engagement, store).map((entry) => {
    if (!key) return { id: entry.id, name: entry.name, ok: false, detail: "no key for this engagement" };
    try {
      const plaintext = openEvidence(key, readFileSync(entryPath(dir, entry.id)));
      if (sha256(plaintext) !== entry.sha256) return { id: entry.id, name: entry.name, ok: false, detail: "content hash mismatch" };
      if (plaintext.length !== entry.bytes) return { id: entry.id, name: entry.name, ok: false, detail: "size mismatch" };
      return { id: entry.id, name: entry.name, ok: true, detail: "ok" };
    } catch (e) {
      return { id: entry.id, name: entry.name, ok: false, detail: e instanceof Error ? e.message : "unreadable" };
    }
  });
  return { chain, entries };
}
