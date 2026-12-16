// The HP2P site: static HTML only, written into ../worker/public by src/integration.mjs.
// The page's scripts and styles are hand-written files in worker/public; nothing is inline,
// because its Content-Security-Policy would block it.
import { defineConfig } from "astro/config";
import { hp2pPage } from "./src/integration.mjs";

export default defineConfig({
  output: "static",
  publicDir: "./public-none", // worker/public is the output, not an input
  build: { format: "file", inlineStylesheets: "never" },
  compressHTML: false, // the built HTML is committed: keep its diffs readable
  devToolbar: { enabled: false },
  markdown: { syntaxHighlight: false }, // highlighting writes style=""
  integrations: [hp2pPage()],
});
