# Example

`page.html` has one inline `<script>` and one inline `<style>`.
`_headers` deliberately contains stale hashes.

```sh
# From the repository root: see the mismatch (exit code 1)
python3 csp_headers_check.py examples/page.html examples/_headers

# Add the correct hashes, then verify (exit code 0)
python3 csp_headers_check.py examples/page.html examples/_headers --fix
python3 csp_headers_check.py examples/page.html examples/_headers
```

## Expected output

First run (stale hashes): `DIFF` lines for `script-src` and `style-src`,
`Mismatch found.`, exit code `1`.

After `--fix`: `FIXED`, then `OK ... (after fix)` and
`All detected CSP hashes match.`, exit code `0`. The stale hashes are kept
by default; add `--prune` to remove them.
