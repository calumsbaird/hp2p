# site/

The HP2P site (Overview, Docs, Status), built with Astro into `../worker/public`. That
folder is what the Worker serves and what the npm package ships, so the built HTML is
committed.

```sh
npm ci
npm run build   # writes worker/public/{index,docs,status}.html
npm run check   # build, then fail if worker/public differs from what's committed
```

| Path | |
|---|---|
| `src/site.mjs` | the deployment's hosts and repository, and the top bar's tabs |
| `src/layouts/Base.astro` | the head, top bar and footer every page shares |
| `src/components/` | the header and footer, `<Code>` for samples, and the diagrams |
| `src/pages/` | one file per page; `status.astro` renders `INTENT.md` and `ROADMAP.md` |
| `src/integration.mjs` | after the build: refuses anything inline, fixes `.md` links, writes into `worker/public` |

Two rules:

- **Nothing inline.** No `<style>`, inline `<script>` or `style=""`: the page's
  Content-Security-Policy (`worker/public/_headers`) blocks them. Styles go in
  `worker/public/*.css`. The build fails if one slips in.
- **No client-side JavaScript from Astro.** The app is `worker/public/app.js`, which the
  home page loads. Keep the ids in `index.astro` in step with it.
