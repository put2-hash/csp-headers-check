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
