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
  `_headers` files, including files with several rule blocks / policies.
- Supports `sha256-`, `sha384-`, and `sha512-` hashes, and honours the
  effective directive (`script-src-elem` / `style-src-elem` override
  `script-src` / `style-src`, with `default-src` as fallback).
- Parses HTML with a real HTML parser, not regex.
- `--fix` rewrites stale hashes in place, preserving other CSP sources such
  as `'self'`.
- Exit code `0` only when every detected hash matches — `--fix` re-verifies
  after rewriting and still exits `1` if a mismatch remains — so it can gate
  a deploy script or CI step.
- External scripts (`<script src="...">`) are ignored; only inline blocks are
  hashed.
- No dependencies beyond the Python 3 standard library.

## Requirements

- Python 3.10 or newer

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

- Only hash sources are checked; nonce-based policies and the overall
  strength of the policy are out of scope.
- A matching hash only means the policy and the HTML agree. It does not mean
  the site as a whole is safe to deploy.
- HTML is parsed with Python's `html.parser`, which is not a full browser
  parser. For severely malformed markup its interpretation can differ from
  a browser's, so treat a mismatch on such pages as a prompt to inspect.

## Tests

```sh
python3 -m pytest tests/
```

## Contributing

Issues and pull requests are welcome. Please include a small example HTML and
`_headers` pair that reproduces the problem.

## License

[MIT](LICENSE)

## Behaviour notes

- `--fix` only *adds* missing hashes. Hashes already present that do not
  match the given HTML are kept, because they may belong to another page
  sharing the policy. Use `--fix --prune` to remove them explicitly.
- Directive names are matched case-insensitively, base64url hashes are
  recognised, a final directive without `;` is handled, and
  comma-separated policy lists are checked policy by policy.
- Concurrent `--fix` runs coordinate through an advisory lock on the
  `_headers` directory, held from reading until replacement. The lock is
  POSIX-only (`fcntl`); on Windows it is unavailable and the tool warns
  that runs are not coordinated. Writers that ignore the lock can still
  race; the inode/content re-check narrows but does not eliminate that
  window, so this is not race-free against uncooperative writers.
- When `_headers` contains several URL rules with CSP policies, pass
  `--pattern '/admin/*'` to say which rule the HTML belongs to. Without
  it the tool refuses, rather than adding one page's hashes to another
  rule's policy. Other rules are left byte-identical.
- Directory `fsync` after replacement is best-effort: on filesystems
  that reject it, rename durability across a crash is not guaranteed.
- Atomic replacement creates a new inode: ACLs, extended attributes,
  SELinux labels, and hardlink relationships are not preserved.
  Permission bits are carried over, and ownership where permitted.
- Only inline `<script>`/`<style>` *elements* are checked. Inline event
  handlers (`onclick=...`), `style="..."` attributes, and external
  resources (SRI) are out of scope.
- The HTML file is read as UTF-8. Pages in other encodings are not
  supported; hashes are computed over the UTF-8 text of inline blocks.
