// The HP2P page's HTML, built into ../worker/public by `npm run build` (copy.mjs).
// Static output only, and nothing inline: the page's Content-Security-Policy
// (worker/public/_headers) allows styles and scripts from files alone, so a <style>,
// an inline <script> or a style="" attribute would be blocked in production.
import { defineConfig } from "astro/config";

export default defineConfig({
  output: "static",
  outDir: "./dist",
  publicDir: "./no-public", // the page's own files stay in worker/public
  build: { format: "file", inlineStylesheets: "never" },
  compressHTML: false, // the built HTML is committed: keep its diffs readable
  devToolbar: { enabled: false },
  markdown: { syntaxHighlight: false }, // highlighting writes style=""
});
