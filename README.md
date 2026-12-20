# JWT Decoder

A tiny, fast JWT decoder. Paste a token, read the header and payload, inspect claims. No accounts, no backend, no build step.

Decoding runs in your browser. This tool does **not** verify signatures.

## Local preview

Open `index.html` in a browser, or serve the folder:

```bash
npx serve .
```

Then visit the URL shown in the terminal (usually `http://localhost:3000`).

## Push to GitHub

```bash
git init
git add .
git commit -m "Add JWT Decoder"
gh repo create jwt-decoder --public --source=. --remote=origin --push
```

## Deploy on Vercel

1. Go to [vercel.com](https://vercel.com) and sign in with GitHub.
2. Click **Add New… → Project**.
3. Import the `jwt-decoder` repo.
4. Leave Framework Preset as **Other** (static files).
5. Click **Deploy**.

Later deploys happen automatically on every push to `main`.

### CLI option

```bash
npx vercel@48.0.0
```

## Get indexed on Google (after Vercel)

1. Deploy and copy your live URL (example: `https://decode-jwt.vercel.app`).
2. If the URL differs, update `canonical` / `og:url` / JSON-LD in `index.html`, plus `robots.txt` and `sitemap.xml`, then push again.
3. Add the site in [Google Search Console](https://search.google.com/search-console) (URL prefix).
4. Submit `https://YOUR-DOMAIN/sitemap.xml`.
5. Use **URL Inspection → Request indexing** on the homepage.

### SEO note

Keywords like “jwt decoder” are competitive. On-page SEO helps Google understand the page; ranking also needs time, links, and real usage.
