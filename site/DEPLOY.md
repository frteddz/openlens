# Cloudflare Pages deploy

Static site source is in `site/`. It needs Node and npm for Wrangler.

On CachyOS:

```sh
sudo pacman -S nodejs npm
```

From the repo root:

```sh
npx wrangler login
npx wrangler pages deploy ./site --project-name openlens
```

Current live site: `https://openlens-1un.pages.dev`

The production deployment URL is
`https://41a149f7.openlens-1un.pages.dev`.

If the project name is taken, change `openlens` in the command and in
`wrangler.toml` at the repo root.
