# csp-headers-check

Check (and fix) the CSP `sha256-` hashes of inline `<script>` / `<style>`
blocks against a `_headers` file, e.g. on Cloudflare Pages.

## Why

A strict Content-Security-Policy can pin every inline block by hash:

```
Content-Security-Policy: script-src 'sha256-...'; style-src 'sha256-...';
```

Edit one character of an inline block and its hash no longer matches.
The browser then silently blocks that block and the page looks broken,
even though the HTML itself is fine. This tool catches that before deploy.

## Usage

```sh
python3 csp_headers_check.py page.html _headers          # check only
python3 csp_headers_check.py page.html _headers --fix    # rewrite stale hashes
python3 csp_headers_check.py page.html deploy-a/_headers deploy-b/_headers
```

Exit code `0` when every hash matches, `1` on a mismatch, so it can gate
a deploy script or CI step. External scripts (`<script src=...>`) are
ignored; only inline blocks are hashed. Other CSP sources in the
directive (like `'self'`) are preserved when `--fix` rewrites hashes.

No dependencies beyond the Python 3 standard library.

## Tests

```sh
python3 -m pytest tests/
```
