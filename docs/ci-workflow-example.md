# CI workflow example

Gate a deploy on CSP hashes staying in sync, and evaluate policy strength
separately. `csp-headers-check` covers hash validation/maintenance; a CSP
evaluator covers policy strength. They complement each other.

Replace every `<VERIFIED_..._SHA>` placeholder with a full commit SHA you
have verified (for the tool, use the SHA of a release you have reviewed,
not the moving default branch). Pinning keeps CI reproducible and prevents
an unexpected upstream change from altering what your pipeline executes.

```yaml
name: CSP checks

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  csp-hashes:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout project
        uses: actions/checkout@<VERIFIED_CHECKOUT_COMMIT_SHA>

      - name: Set up Python
        uses: actions/setup-python@<VERIFIED_SETUP_PYTHON_COMMIT_SHA>
        with:
          python-version: "3.12"

      # Build the site before this step if dist/ is not committed.
      - name: Get CSP hash checker (pinned)
        run: |
          git init -q /tmp/csp-check
          git -C /tmp/csp-check remote add origin https://github.com/put2-hash/csp-headers-check.git
          git -C /tmp/csp-check fetch -q --depth 1 origin <VERIFIED_TOOL_COMMIT_SHA>
          git -C /tmp/csp-check checkout -q FETCH_HEAD

      - name: Validate CSP hashes
        run: |
          python3 /tmp/csp-check/csp_headers_check.py \
            dist/index.html \
            dist/_headers

  deploy:
    needs: csp-hashes
    runs-on: ubuntu-latest
    steps:
      - name: Deploy
        run: echo "Replace with actual deployment command"
```

The validation step fails the job (non-zero exit) when hashes are stale, and
`needs: csp-hashes` keeps the deploy job from running in that case
(fail-closed). `permissions: contents: read` keeps `GITHUB_TOKEN`
least-privilege.

Notes:

- Run it against the *built* HTML that will actually be deployed; make sure
  your build step runs before validation, or the check will fail on missing
  files rather than stale hashes.
- With several URL rules in `_headers`, add `--pattern '/admin/*'` (one step
  per rule/page pair).
- For policy-strength analysis, evaluate the same policy with Google CSP
  Evaluator (a library/web tool, not a CLI in this workflow); for live
  response headers, use an HTTP header analyzer such as humble; for TLS,
  testssl.sh.
