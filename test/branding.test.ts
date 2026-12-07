import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { applyBranding, loadBranding, renderReportHtml } from "../src/report.js";

const tmp = (): string => mkdtempSync(join(tmpdir(), "vapt-brand-"));

test("branding: strict validation and the markdown header", () => {
  const dir = tmp();
  const file = join(dir, "branding.json");
  writeFileSync(file, JSON.stringify({ client: "Acme Corp", classification: "CONFIDENTIAL" }));
  const branding = loadBranding(file);
  assert.equal(branding.client, "Acme Corp");

  const branded = applyBranding("# Report\n\nbody", branding);
  assert.ok(branded.startsWith("> **CONFIDENTIAL**\n> Prepared for **Acme Corp**\n\n# Report"));
  assert.equal(applyBranding("# Report", {}), "# Report");

  writeFileSync(file, JSON.stringify({ client: "Acme", extra: "nope" }));
  assert.throws(() => loadBranding(file), /unknown branding key "extra"/);
  writeFileSync(file, JSON.stringify({ client: 7 }));
  assert.throws(() => loadBranding(file), /client must be a string/);
  writeFileSync(file, "[]");
  assert.throws(() => loadBranding(file), /must be a JSON object/);
  assert.throws(() => loadBranding(join(dir, "missing.json")), /not readable/);
});

test("branding: the HTML report embeds the banner and the logo as a data URI", () => {
  const dir = tmp();
  const logo = join(dir, "logo.png");
  writeFileSync(
    logo,
    Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==", "base64"),
  );
  const html = renderReportHtml("# Report", "Acme — VAPT Report", { client: "Acme <Corp>", classification: "CONFIDENTIAL", logo });
  assert.ok(html.includes('<div class="classification">CONFIDENTIAL</div>'));
  assert.ok(html.includes("Prepared for <strong>Acme &lt;Corp&gt;</strong>"), "client text is escaped");
  assert.ok(html.includes('src="data:image/png;base64,'), "logo is embedded, not referenced");
  assert.ok(html.includes("<title>Acme — VAPT Report</title>"));

  const bad = join(dir, "logo.bmp");
  writeFileSync(bad, "x");
  assert.throws(() => renderReportHtml("# x", "t", { logo: bad }), /must be png, jpg or svg/);
  assert.throws(() => renderReportHtml("# x", "t", { logo: join(dir, "nope.png") }), /not readable/);
});
