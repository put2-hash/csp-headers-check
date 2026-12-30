# Contributing

Thanks for your interest in csp-headers-check.

## Reporting bugs

Please open an issue with a small example `page.html` and `_headers` pair
that reproduces the problem, the command you ran, and the output you got.

## Pull requests

- Keep the tool dependency-free (Python standard library only, 3.10+).
- Add or update tests in `tests/` for any behaviour change; run
  `python3 -m pytest tests/` before submitting.
- Security-sensitive changes (file writing, policy parsing) should explain
  the threat model in the pull request description.

## Scope

This tool validates and repairs CSP hashes for inline `<script>`/`<style>`
elements in `_headers` files. Features outside that scope are unlikely to
be merged; when in doubt, open an issue first.
