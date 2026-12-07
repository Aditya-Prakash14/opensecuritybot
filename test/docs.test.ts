import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

test("docs build: generates sitemap.xml and robots.txt with absolute canonical URLs", () => {
  const r = spawnSync(process.execPath, ["apps/docs/build.mjs"], {
    cwd: process.cwd(),
    encoding: "utf8",
    env: { ...process.env, SITE_ORIGIN: "https://example.test" },
  });
  assert.equal(r.status, 0, r.stderr);

  const dist = join(process.cwd(), "apps", "docs", "dist");
  const sitemap = readFileSync(join(dist, "sitemap.xml"), "utf8");
  assert.match(sitemap, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
  assert.match(sitemap, /<loc>https:\/\/example\.test\/<\/loc>/);
  assert.match(sitemap, /<loc>https:\/\/example\.test\/docs\/cli-reference\/<\/loc>/);
  assert.match(sitemap, /<loc>https:\/\/example\.test\/docs\/changelog\/<\/loc>/);

  const robots = readFileSync(join(dist, "robots.txt"), "utf8");
  assert.match(robots, /^User-agent: \*$/m);
  assert.match(robots, /Sitemap: https:\/\/example\.test\/sitemap\.xml/);
});

test("docs build: pages carry JSON-LD structured data", () => {
  const r = spawnSync(process.execPath, ["apps/docs/build.mjs"], {
    cwd: process.cwd(),
    encoding: "utf8",
    env: { ...process.env, SITE_ORIGIN: "https://example.test" },
  });
  assert.equal(r.status, 0, r.stderr);

  const extract = (file: string): any => {
    const html = readFileSync(join(process.cwd(), "apps", "docs", "dist", file), "utf8");
    const m = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(html);
    assert.ok(m, `${file} has a JSON-LD script`);
    return JSON.parse(m[1]!);
  };

  const home = extract("index.html");
  assert.equal(home["@type"], "SoftwareApplication");
  assert.equal(home.url, "https://example.test/");
  assert.equal(home.offers.price, "0");
  assert.equal(home.codeRepository, "https://github.com/Aditya-Prakash14/opensecuritybot");

  const article = extract("docs/getting-started/index.html");
  assert.equal(article["@type"], "TechArticle");
  assert.equal(article.headline, "Getting started");
  assert.equal(article.url, "https://example.test/docs/getting-started/");
  assert.equal(article.isPartOf.url, "https://example.test/");
});
