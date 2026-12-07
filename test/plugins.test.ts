import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { loadPluginNormalizers } from "../src/plugins.js";

const tmp = (): string => mkdtempSync(join(tmpdir(), "vapt-plugins-"));

test("plugins: loads normalizer modules from a directory", async () => {
  const dir = tmp();
  writeFileSync(
    join(dir, "custom.mjs"),
    'export default { normalizers: { "acme-scanner": (output, fallback) => [{ target: fallback, title: output.trim() }] } };\n',
  );
  const plugins = await loadPluginNormalizers(dir);
  assert.equal(plugins.size, 1);
  assert.deepEqual(plugins.get("acme-scanner")!("raw output", "https://x"), [{ target: "https://x", title: "raw output" }]);
});

test("plugins: no directory configured loads nothing, a missing one is fatal", async () => {
  const prev = process.env.VAPT_PLUGINS_DIR;
  delete process.env.VAPT_PLUGINS_DIR;
  try {
    assert.equal((await loadPluginNormalizers()).size, 0);
  } finally {
    if (prev !== undefined) process.env.VAPT_PLUGINS_DIR = prev;
  }
  await assert.rejects(() => loadPluginNormalizers(join(tmp(), "missing")), /not found/);
});

test("plugins: bad shape, collisions and shadowing are fatal and named", async () => {
  const cases: Array<[string, RegExp]> = [
    ["export default { nope: true };", /bad\.mjs: default export must be \{ normalizers/],
    ['export default { normalizers: { "nuclei-jsonl": () => [] } };', /bad\.mjs: normalizer "nuclei-jsonl" shadows a built-in/],
    ['export default { normalizers: { "Bad Name": () => [] } };', /bad\.mjs: invalid normalizer name "Bad Name"/],
    ['export default { normalizers: { acme: "not a function" } };', /bad\.mjs: normalizer "acme" must be a function/],
    ['throw new Error("boom");', /bad\.mjs: failed to import \(boom\)/],
  ];
  for (const [content, expected] of cases) {
    const dir = tmp();
    writeFileSync(join(dir, "bad.mjs"), content);
    await assert.rejects(() => loadPluginNormalizers(dir), expected);
  }

  const dup = tmp();
  writeFileSync(join(dup, "a.mjs"), "export default { normalizers: { acme: () => [] } };");
  writeFileSync(join(dup, "b.mjs"), "export default { normalizers: { acme: () => [] } };");
  await assert.rejects(() => loadPluginNormalizers(dup), /b\.mjs: normalizer "acme" is already provided/);
});
