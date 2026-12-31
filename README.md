# csp-headers-check

[![tests](https://github.com/put2-hash/csp-headers-check/actions/workflows/tests.yml/badge.svg)](https://github.com/put2-hash/csp-headers-check/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/csp-headers-check)](https://pypi.org/project/csp-headers-check/) [![Release](https://img.shields.io/github/v/release/put2-hash/csp-headers-check)](https://github.com/put2-hash/csp-headers-check/releases)

CSP hash validation for inline script and style elements: check — and
optionally fix — the Content Security Policy (CSP) hashes declared in a
`_headers` file (for example on Cloudflare Pages) against the inline
`<script>` and `<style>` elements of an HTML page. Stale hash detection
with atomic file replacement, suitable for CI/CD integration.

![Demo: detecting and fixing stale CSP hashes](docs/demo.gif)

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
- `--fix` adds missing hashes in place, preserving other CSP sources such
  as `'self'` and hashes that may belong to other pages (`--prune` removes
  those explicitly).
- Exit code `0` when no stale hash would block the page — `--fix` re-verifies
  after rewriting and still exits `1` if a mismatch remains — so it can gate
  a deploy script or CI step.
- External scripts (`<script src="...">`) are ignored; only inline blocks are
  hashed.
- A directive where `'unsafe-inline'` is still active (no hash, nonce, or —
  for scripts — `'strict-dynamic'` alongside it) is reported as `WARN` and
  left unchanged by `--fix`: adding a hash would make browsers ignore
  `'unsafe-inline'` and could break inline event handlers or style
  attributes, which this tool does not hash. Exit code stays `0` unless a
  hash-protected directive mismatches. If one directive gives script and
  style different outcomes (for example `default-src` with
  `'unsafe-inline' 'strict-dynamic'`), the tool refuses to rewrite it and
  exits `1`; split it into `script-src` and `style-src`.
- No dependencies beyond the Python 3 standard library.

## Requirements

- Python 3.10 or newer
- No external dependencies (standard library only)

## Quick start

```sh
pip install csp-headers-check

csp-headers-check page.html _headers
```

Or run it from a clone, with no installation:

```sh
git clone https://github.com/put2-hash/csp-headers-check.git
cd csp-headers-check
python3 csp_headers_check.py page.html _headers
```

## Usage

Check only:

```sh
csp-headers-check page.html _headers
```

Rewrite stale hashes in place:

```sh
csp-headers-check page.html _headers --fix
```

When `_headers` contains several URL rules, select the rule the page
belongs to (URL pattern selection is required there, so one page's hashes
are never added to another rule's policy):

```sh
csp-headers-check page.html _headers \
  --pattern '/admin/*' --allow-overlap --fix
```

Check the same page against several `_headers` files (for example separate
production and preview deployments):

```sh
csp-headers-check page.html deploy-a/_headers deploy-b/_headers
```

## How it works

1. Extracts the inline `<script>` and `<style>` blocks from the HTML file.
2. Computes the required CSP hash of each block using the supported
   algorithms: SHA-256, SHA-384, and SHA-512, matching the algorithms the
   policy already declares (SHA-256 when it declares none).
3. Reads the effective directive (`script-src-elem` / `style-src-elem`,
   falling back to `script-src` / `style-src`, then `default-src`) of the
   selected URL rule and compares the declared hashes with the computed
   ones.
4. Reports any missing hash and exits non-zero; with `--fix`, it adds the
   missing hashes and re-verifies before reporting success.

## Limitations

- With `--pattern`, only the selected rule is checked. Cloudflare Pages applies
  **every** rule matching a URL and joins repeated headers with a comma, so
  browsers enforce all of those policies. With several CSP rules the tool exits
  2 unless `--allow-overlap` is given; it does not work out which rules overlap.

- Only hash sources are checked; nonce-based policies and the overall
  strength of the policy are out of scope.
- A matching hash only means the policy and the HTML agree. It does not mean
  the site as a whole is safe to deploy.
- HTML is parsed with Python's `html.parser`, which is not a full browser
  parser. For severely malformed markup its interpretation can differ from
  a browser's, so treat a mismatch on such pages as a prompt to inspect.

## Security profile and limitations

`csp-headers-check` is a lightweight Python CLI tool with no third-party
runtime dependencies. It relies exclusively on Python's standard library,
reducing exposure to third-party package dependency risks.

The source code is publicly available for review. However, public
availability does not replace independent security auditing or secure
release practices. The
`--fix` functionality uses atomic file replacement and POSIX advisory
directory locking where supported.

However, these design choices do not eliminate all supply-chain,
filesystem, or concurrency risks. In particular, advisory locking is
POSIX-only, and external writers that do not cooperate with the lock may
still introduce race conditions.

The tool has a deliberately narrow scope: it validates and updates CSP
hashes for inline HTML script and style elements. It does not assess the
overall strength of a CSP policy, detect XSS vulnerabilities, audit live
HTTP response headers, or evaluate TLS configurations.

For comprehensive web security assessments, it should be used alongside
dedicated CSP evaluators (such as Google CSP Evaluator), HTTP security
header analyzers (such as humble or the OWASP Secure Headers Project), and
TLS testing tools (such as testssl.sh).

## Tests

The tool itself has no external dependencies; running the test suite
requires `pytest` (`pip install pytest`).

```sh
python3 -m pytest tests/
```

## Contributing

Issues and pull requests are welcome. Please include a small example HTML and
`_headers` pair that reproduces the problem.

## License

[MIT](LICENSE)


## GitHub Action

```yaml
- uses: put2-hash/csp-headers-check@v1.1.3
  with:
    html: dist/index.html
    headers: dist/_headers
    # pattern: "/*"   # only when _headers has multiple rules
    # fix: "true"     # add missing hashes instead of only checking
    # prune: "true"   # also remove stale hashes (requires fix)
```

| Input | Required | Default |
|---|---|---|
| `html` | yes | - |
| `headers` | no | `_headers` |
| `pattern` | no | (empty) |
| `fix` | no | `false` |
| `prune` | no | `false` |
| `version` | no | `1.1.3` |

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



## Platform notes & limits

- **Static assets only:** On Cloudflare Pages, `_headers` applies only to static asset responses; responses from Pages Functions or Workers must set CSP headers in code.
- **Limits:** Cloudflare Pages allows at most 100 header rules per `_headers` file and 2,000 characters per line.

## Roadmap

`csp-headers-check` stays a focused **CSP Hash Build Gate** for static deployments, not a general-purpose policy auditor:

- [x] **v1.1.x — Distribution & CI/CD:** PyPI package, composite GitHub Action on Marketplace, OIDC Trusted Publishing.
- [ ] **v1.2.0 — Multi-file Build Gate:** recursive `dist/` scanning, HTML-to-route mapping, cross-page hash aggregation.
- [ ] **v1.3.0 — CSP3 diagnostics:** warnings for inline event handlers and `style=` attributes.
- [ ] **v1.4.0 — Opt-in hardening profile:** optional checks for `object-src`, `base-uri`, `frame-ancestors`, reporting.
