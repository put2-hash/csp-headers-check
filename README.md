# csp-headers-check

Check — and optionally fix — the Content-Security-Policy (CSP) `sha256-`
hashes of inline `<script>` and `<style>` blocks against a `_headers` file,
for example on Cloudflare Pages.

## Why

A strict Content-Security-Policy can pin every inline block by hash instead of
allowing `'unsafe-inline'`:

```
Content-Security-Policy: script-src 'sha256-...'; style-src 'sha256-...';
```

Edit one character of an inline block and its hash no longer matches. The
browser then silently blocks that block and the page looks broken, even though
the HTML itself is fine and the deploy succeeded. This tool catches stale
hashes before you deploy.

## Features

- Verifies every inline `<script>` and `<style>` hash against one or more
  `_headers` files.
- `--fix` rewrites stale hashes in place, preserving other CSP sources such
  as `'self'`.
- Exit code `0` when every hash matches, `1` on a mismatch, so it can gate a
  deploy script or CI step.
- External scripts (`<script src="...">`) are ignored; only inline blocks are
  hashed.
- No dependencies beyond the Python 3 standard library.

## Requirements

- Python 3.8 or newer

## Usage

Check only:

```sh
python3 csp_headers_check.py page.html _headers
```

Rewrite stale hashes in place:

```sh
python3 csp_headers_check.py page.html _headers --fix
```

Check the same page against several `_headers` files (for example separate
production and preview deployments):

```sh
python3 csp_headers_check.py page.html deploy-a/_headers deploy-b/_headers
```

## How it works

1. Extracts the inline `<script>` and `<style>` blocks from the HTML file.
2. Computes the SHA-256 hash of each block, encoded the way CSP expects
   (`sha256-<base64>`).
3. Reads the `script-src` and `style-src` hashes declared in each `_headers`
   file and compares the two sets.
4. Reports any mismatch and exits non-zero; with `--fix`, it rewrites the
   declared hashes to the computed ones.

## Limitations

- Only `sha256-` hashes are handled (not `sha384-` / `sha512-`).
- The HTML is scanned as text, not parsed as a DOM, so inline blocks inside
  comments or template strings may be picked up too.

## Tests

```sh
python3 -m pytest tests/
```

## Contributing

Issues and pull requests are welcome. Please include a small example HTML and
`_headers` pair that reproduces the problem.

## License

[MIT](LICENSE)
