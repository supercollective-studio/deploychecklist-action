# Deploy Checklist Launch Gate

Catch accidental `noindex` tags, broken Open Graph cards, redirect loops, and missing security headers on every preview deployment before merging to `main`.

Runs all 11 [Deploy Checklist](https://deploychecklist.dev/) URL checks on Node 20 with zero external runtime dependencies and no headless browser overhead:

- HTTP-to-HTTPS and `www` redirects
- `robots.txt` crawl rules
- XML sitemaps
- Meta tags (`title`, `description`, `viewport`, `lang`, `charset`, `H1`)
- Accidental `noindex` (`meta robots`, `googlebot`, `X-Robots-Tag`, `robots.txt`)
- Canonical tags and HTTP `Link` canonicals
- Open Graph tags and `og:image` validation
- X / Twitter card tags
- Favicons and web app manifest
- HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, framing, `Referrer-Policy`)
- RDAP domain expiry (automatically skipped when `preview: true`)

## Quick start (Vercel preview deploy)

```yaml
name: Launch Gate

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  launch-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Run Deploy Checklist Launch Gate
        uses: supercollective-studio/deploychecklist-action@v1
        with:
          url: ${{ vars.PREVIEW_URL }}
          preview: true
          fail-on: fail
          ignore: header-noindex
          headers: |
            x-vercel-protection-bypass: ${{ secrets.VERCEL_AUTOMATION_BYPASS_SECRET }}
```

## Cloudflare Pages or Access-protected staging

```yaml
- name: Run Deploy Checklist Launch Gate
  uses: supercollective-studio/deploychecklist-action@v1
  with:
    url: ${{ vars.STAGING_URL }}
    preview: true
    fail-on: fail
    headers: |
      CF-Access-Client-Id: ${{ secrets.CF_ACCESS_CLIENT_ID }}
      CF-Access-Client-Secret: ${{ secrets.CF_ACCESS_CLIENT_SECRET }}
```

## Security guarantee for preview bypass headers

Custom headers passed via `headers` are attached **strictly when the request matches the exact origin of the target `url`**. Cross-origin redirects, third-party CDN images, DNS-over-HTTPS lookups, and RDAP queries never receive your secret headers.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `url` | *(required)* | Target live, preview, or staging URL to scan |
| `fail-on` | `fail` | Exit non-zero on `fail`, `warn`, or `none` |
| `preview` | `false` | Preview-deploy preset (skips `domain-expiry` automatically) |
| `tools` | *(all)* | Comma-separated subset of checkers to run |
| `skip` | *(none)* | Comma-separated checkers to skip |
| `ignore` | *(none)* | Comma-separated rule IDs to ignore (e.g. `header-noindex`) |
| `headers` | *(none)* | Newline-separated `Header-Name: value` pairs sent strictly same-origin |
| `allow-local` | `false` | Allow `localhost` / private dev server URLs booted inside the runner |
| `timeout-ms` | `30000` | Whole-scan timeout in milliseconds (`1000`–`300000`) |
| `comment` | `true` | Upsert a single summary comment on pull requests |
| `github-token` | `${{ github.token }}` | Token used to post/update the PR comment |

## Outputs

- `status` (`pass` or `fail`)
- `failures`, `warnings`, `passed`, `errors`
- `report-url` (link to open the URL in the interactive `deploychecklist.dev/scan/` tool)
- `json` (full evaluation + raw scan JSON)

## CLI

Run the exact same engine locally or in any CI system:

```sh
npx @supercollective/deploychecklist https://example.com
```

Full docs and Team/Org early access: [deploychecklist.dev/ci/](https://deploychecklist.dev/ci/)
