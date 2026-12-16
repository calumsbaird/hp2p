// After `astro build`: refuse anything inline (the page's Content-Security-Policy,
// worker/public/_headers, would block it in production), point links between the
// repository's markdown files at the right place, and write the pages into worker/public,
// which the Worker serves and the npm package ships.
import { readdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { site } from "./site.mjs";

const OUT = fileURLToPath(new URL("../../worker/public/", import.meta.url));
// On the Status page INTENT.md and ROADMAP.md are sections; any other .md is on GitHub.
const LOCAL = { "INTENT.md": "#intent", "ROADMAP.md": "#roadmap" };
const relink = (html) =>
  html.replace(/href="([^"#:/][^":]*?\.md)(#[^"]*)?"/g, (_, file, hash) =>
    `href="${file in LOCAL ? hash || LOCAL[file] : `${site.repo}/blob/main/${file}${hash || ""}`}"`);

const INLINE = [
  [/<style[\s>]/i, "<style>"],
  [/<script(?![^>]*\bsrc=)[^>]*>/i, "inline <script>"],
  [/\sstyle="/i, 'style="" attribute'],
];

export function hp2pPage() {
  return {
    name: "hp2p-page",
    hooks: {
      "astro:build:done": ({ dir, logger }) => {
        const dist = fileURLToPath(dir);
        if (existsSync(join(dist, "_astro"))) throw new Error("a component emitted its own CSS or JS (dist/_astro): put styles in worker/public");
        const pages = readdirSync(dist).filter((f) => f.endsWith(".html"));
        const built = pages.map((f) => [f, relink(readFileSync(join(dist, f), "utf8"))]);
        const bad = built.flatMap(([f, html]) => INLINE.filter(([re]) => re.test(html)).map(([, what]) => `${f}: ${what}`));
        if (bad.length) throw new Error("blocked by the page's CSP:\n  " + bad.join("\n  "));
        for (const [f, html] of built) writeFileSync(join(OUT, f), html);
        logger.info(`wrote ${pages.join(", ")} to worker/public`);
      },
    },
  };
}
