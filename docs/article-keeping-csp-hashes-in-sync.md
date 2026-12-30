# Keeping CSP Hashes in Sync with Static HTML: Building a Safe Python CLI Tool

A strict Content Security Policy (CSP) can pin every inline `<script>` and
`<style>` block by its hash instead of allowing `'unsafe-inline'`. That is a
strong posture for a static site — until you edit one character of an inline
block. The hash no longer matches, the browser silently blocks the block, and
the page looks broken even though the HTML is fine and the deploy succeeded.

I hit exactly this while maintaining a static site whose headers live in a
`_headers` file (the Cloudflare Pages / Netlify convention). The fix I needed
was small: compare the hashes declared in `_headers` with the hashes of the
inline blocks actually in the HTML, report any mismatch before deploying, and
optionally repair the file. That became
[csp-headers-check](https://github.com/put2-hash/csp-headers-check), a
dependency-free Python CLI.

## The naive version, and why it was not enough

The first version extracted inline blocks with a regular expression, computed
SHA-256 hashes, and rewrote the `script-src`/`style-src` lines. It worked for
my page. Then I had it reviewed adversarially, and the review found the kind
of problems that matter for a tool whose whole job is editing a security
configuration:

- **Regex HTML parsing** breaks on attributes containing `>`, comments, and
  abnormal markup. The tool now uses a real HTML parser.
- **`--fix` reported success blindly.** It exited `0` even when the rewrite
  changed nothing. It now re-verifies after fixing and exits non-zero if a
  mismatch remains, so it can gate a CI deploy.
- **Deleting hashes is dangerous.** An early version replaced the whole hash
  list, which removes hashes that may belong to another page sharing the
  policy. Now `--fix` only *adds* missing hashes; removal requires an
  explicit `--prune`.
- **Cross-URL widening.** With several URL rules in one `_headers` file,
  adding one page's hashes to every rule widens policies that were never
  checked. The tool now refuses ambiguous multi-rule files unless you pass
  `--pattern '/admin/*'` to say which rule the page belongs to, and leaves
  other rules byte-identical.
- **Cross-policy mixing.** Comma-separated policy lists are processed
  independently, each with its own declared algorithm (SHA-256, SHA-384, or
  SHA-512), so a SHA-512 policy never receives SHA-256 hashes from a sibling
  policy.
- **Writing the file safely.** Replacement is atomic (temporary file in the
  same directory, mode `0600` from birth, `fsync`, rename), preserves
  permission bits and symlinks, validates that the target is a regular file,
  and re-checks inode and content before renaming. Concurrent `--fix` runs
  coordinate through an advisory lock on POSIX; the README documents plainly
  that uncooperative external writers can still race, and that locking is
  unavailable on Windows.

Other spec details that turned out to matter: directive names are
case-insensitive, base64url hashes are valid, the final directive may omit
its semicolon, duplicate directives after the first are ignored by browsers,
and the effective directive for elements is `script-src-elem` /
`style-src-elem` before `script-src` / `style-src`, with `default-src` as
fallback.

## What it looks like

```sh
$ python3 csp_headers_check.py page.html _headers
script: 1 inline block(s)
style: 1 inline block(s)
DIFF  _headers script-src
Mismatch found. Re-run with --fix to update.

$ python3 csp_headers_check.py page.html _headers --fix
FIXED _headers
OK    _headers (after fix)
All detected CSP hashes match.
```

Exit codes make it a natural CI gate: `0` only when every detected hash
matches.

## Lessons

1. A tool that edits security configuration must be conservative by default:
   add, don't delete; refuse ambiguity instead of guessing.
2. "Tests pass" is not the same as "behaviour is safe". Several of the worst
   bugs above were found by adversarial review scenarios, then locked in as
   regression tests (31 at the time of writing).
3. Documenting limitations honestly — race windows, platform differences,
   UTF-8-only input, elements but not attributes — builds more trust than
   claiming the tool is "fully secure".

The project is MIT-licensed, requires Python 3.10+, and has no runtime
dependencies: https://github.com/put2-hash/csp-headers-check

Feedback, bug reports with example HTML/`_headers` pairs, and pull requests
are welcome.
