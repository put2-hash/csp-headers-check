# CI workflow example

Gate a deploy on CSP hashes staying in sync, and evaluate policy strength
separately. `csp-headers-check` covers hash validation/maintenance; a CSP
evaluator covers policy strength. They complement each other.

```yaml
name: CSP checks
on: [push, pull_request]

jobs:
  csp-hashes:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Validate CSP hashes against the built HTML
        run: |
          git clone --depth 1 https://github.com/put2-hash/csp-headers-check.git /tmp/csp-headers-check
          python3 /tmp/csp-headers-check/csp_headers_check.py dist/index.html dist/_headers
```

Notes:

- Run it against the *built* HTML that will actually be deployed.
- With several URL rules in `_headers`, add `--pattern '/admin/*'` (one step
  per rule/page pair).
- For policy-strength analysis, evaluate the same policy with Google CSP
  Evaluator; for live response headers, use an HTTP header analyzer such as
  humble; for TLS, testssl.sh.
