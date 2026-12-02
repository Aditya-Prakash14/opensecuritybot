#!/usr/bin/env node
/**
 * Verify the npm tarball we would publish: required files are present and no
 * source/repo-only paths leak in. Run after `npm run build` (CI does both).
 */
import { execFileSync } from "node:child_process";

const required = [
  "dist/cli.js",
  "skills/http-baseline.json",
  "skills/audit/NOTICE.txt",
  "skills/audit/LICENSE-cloudflare.txt",
  "README.md",
  "LICENSE",
  "package.json",
];

const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const output = execFileSync(npm, ["pack", "--dry-run", "--json"], { encoding: "utf8" });
// npm <= 11 prints an array; npm >= 12 prints an object keyed by package name.
const parsed = JSON.parse(output);
const pack = Array.isArray(parsed) ? parsed[0] : Object.values(parsed)[0];
if (!pack?.files) {
  console.error("check-pack: unexpected `npm pack --json` output — update this script");
  process.exit(1);
}
const files = new Set(pack.files.map((f) => f.path));

const missing = required.filter((p) => !files.has(p));
if (missing.length > 0) {
  console.error(`check-pack: missing from the tarball: ${missing.join(", ")}`);
  process.exit(1);
}

const leaked = [...files].filter((p) => /^(src|test|examples|apps|\.github|scripts)\//.test(p) || p === "biome.json");
if (leaked.length > 0) {
  console.error(`check-pack: repo-only files would be published: ${leaked.join(", ")}`);
  process.exit(1);
}

console.log(`check-pack: ${files.size} files — required present, nothing stray`);
