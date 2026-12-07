import { existsSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { NORMALIZERS } from "./normalizers.js";

/**
 * Reviewed third-party normalizers. `VAPT_PLUGINS_DIR` points at a directory of ESM
 * modules, each default-exporting `{ normalizers: { name: fn } }`. Same stance as scan
 * skills: plugins are code, not configuration — load or shape errors are fatal and name
 * the file, because a half-loaded plugin set would silently change what a scan produces.
 */

type Obj = Record<string, unknown>;

/** Maps one tool's stdout to the normalized finding shape (see normalizers.ts). */
export type PluginNormalizer = (output: string, fallbackTarget: string) => Obj[];

const NAME_RE = /^[a-z][a-z0-9-]{1,40}$/;

export function pluginsDir(): string | undefined {
  const dir = process.env.VAPT_PLUGINS_DIR?.trim();
  return dir ? resolve(dir) : undefined;
}

export async function loadPluginNormalizers(dir: string | undefined = pluginsDir()): Promise<Map<string, PluginNormalizer>> {
  const normalizers = new Map<string, PluginNormalizer>();
  if (!dir) return normalizers;
  if (!existsSync(dir)) throw new Error(`plugins directory VAPT_PLUGINS_DIR not found at ${dir}`);

  const files = readdirSync(dir)
    .filter((f) => /\.(mjs|js)$/.test(f))
    .sort();
  for (const file of files) {
    const path = join(dir, file);
    let mod: any;
    try {
      mod = await import(pathToFileURL(path).href);
    } catch (e) {
      throw new Error(`${file}: failed to import (${(e as Error).message})`);
    }
    const spec = mod?.default;
    if (!spec || typeof spec !== "object" || typeof spec.normalizers !== "object" || spec.normalizers === null) {
      throw new Error(`${file}: default export must be { normalizers: { name: fn } }`);
    }
    for (const [name, fn] of Object.entries(spec.normalizers as Record<string, unknown>)) {
      if (!NAME_RE.test(name)) throw new Error(`${file}: invalid normalizer name "${name}" (lowercase letters, digits, dashes)`);
      if ((NORMALIZERS as readonly string[]).includes(name)) throw new Error(`${file}: normalizer "${name}" shadows a built-in`);
      if (normalizers.has(name)) throw new Error(`${file}: normalizer "${name}" is already provided by another plugin`);
      if (typeof fn !== "function") throw new Error(`${file}: normalizer "${name}" must be a function`);
      normalizers.set(name, fn as PluginNormalizer);
    }
  }
  return normalizers;
}
