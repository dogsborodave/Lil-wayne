# The Adventures of Little Wayne

The site at [wayneonaplane.com](https://wayneonaplane.com): a tab per adventure, each a scrolling page of photos and short stories.

- `/` is public and read-only.
- `/admin` is the same page with the posting buttons. Cloudflare Access asks for an emailed code first, and the Worker checks Access's token again on every write.

## How it runs

One Cloudflare Worker (`src/index.js`) serves the page (`public/index.html`), stories from a D1 database and photos from an R2 bucket. Both are created on the first deploy. Every push to `main` deploys through Workers Builds.

## Settings

`ACCESS_ISSUER` and `ACCESS_AUD` in `wrangler.jsonc` come from the Access application. Until both are set, nobody can post.

## Run it locally

```
npm install
npm test
npm run dev
```
