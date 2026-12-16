// Copies the built pages into ../worker/public, which the Worker serves and the package ships,
// after checking that nothing in them is inline (the CSP would block it in production).
import { readdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";

const dist = new URL("./dist/", import.meta.url).pathname;
const out = new URL("../worker/public/", import.meta.url).pathname;
const files = readdirSync(dist);
if (existsSync(join(dist, "_astro"))) throw new Error("dist/_astro: a component emitted its own CSS or JS; keep styles in worker/public");
// Links between the repository's markdown files point at files (ROADMAP.md, INTENT.md#status).
// On the Status page both are sections of one page, and any other file is on GitHub.
const REPO = "https://github.com/calumsbaird/hp2p/blob/main/";
const LOCAL = { "INTENT.md": "#intent", "ROADMAP.md": "#roadmap" };
const relink = (html) =>
  html.replace(/href="([^"#:/][^":]*?\.md)(#[^"]*)?"/g, (_, file, hash) =>
    `href="${file in LOCAL ? hash || LOCAL[file] : REPO + file + (hash || "")}"`);

let bad = [];
for (const f of files.filter((f) => f.endsWith(".html"))) {
  const html = relink(readFileSync(join(dist, f), "utf8"));
  if (/<style[\s>]/i.test(html)) bad.push(`${f}: <style>`);
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) bad.push(`${f}: inline <script>`);
  if (/\sstyle="/i.test(html)) bad.push(`${f}: style="" attribute`);
  if (bad.length) continue;
  writeFileSync(join(out, f), html);
  console.log(`worker/public/${f}`);
}
if (bad.length) { console.error("Blocked by the page's CSP:\n  " + bad.join("\n  ")); process.exit(1); }
