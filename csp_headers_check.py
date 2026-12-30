#!/usr/bin/env python3
"""Check (and optionally fix) CSP hashes for inline script/style blocks.

Static sites served with a strict Content-Security-Policy often pin every
inline <script>/<style> block by its sha256 hash, e.g. in a Cloudflare
Pages `_headers` file. Edit one character of an inline block and the hash
no longer matches: the browser silently blocks that block and the page
looks broken even though the HTML is fine.

Usage:
  python3 csp_headers_check.py page.html _headers
  python3 csp_headers_check.py page.html _headers --fix
  python3 csp_headers_check.py page.html _headers1 _headers2

Exit code 0 when every hash matches, 1 when something differs.
No dependencies beyond the Python 3 standard library.
"""
import argparse
import base64
import hashlib
import pathlib
import re
import sys


def inline_hashes(html: str, tag: str) -> list[str]:
    """sha256 CSP hashes of inline <tag> blocks (external src= skipped)."""
    blocks = re.findall(
        rf"<{tag}\b(?![^>]*\bsrc=)[^>]*>(.*?)</{tag}>", html, re.S | re.I
    )
    return [
        "sha256-" + base64.b64encode(hashlib.sha256(b.encode()).digest()).decode()
        for b in blocks
    ]


def directive_hashes(headers: str, directive: str) -> list[str]:
    m = re.search(rf"{re.escape(directive)}\s+([^;]+);", headers)
    if not m:
        return []
    return re.findall(r"'(sha256-[A-Za-z0-9+/=]+)'", m.group(1))


def rewrite_directive(headers: str, directive: str, new: list[str]) -> str:
    """Replace the hash list of one CSP directive, keeping other sources."""
    def repl(m: re.Match) -> str:
        rest = re.sub(r"'(?:sha256-[A-Za-z0-9+/=]+)'\s*", "", m.group(2)).strip()
        joined = " ".join(f"'{h}'" for h in new)
        tail = f" {rest}" if rest else ""
        return f"{m.group(1)}{joined}{tail};"

    return re.sub(rf"({re.escape(directive)}\s+)([^;]+);", repl, headers, count=1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("html", help="HTML file with inline script/style blocks")
    parser.add_argument("headers", nargs="+", help="_headers file(s) to check")
    parser.add_argument("--fix", action="store_true",
                        help="rewrite stale hashes in the _headers file(s)")
    args = parser.parse_args(argv)

    html = pathlib.Path(args.html).read_text(encoding="utf-8", errors="replace")
    want = {
        "script-src": inline_hashes(html, "script"),
        "style-src": inline_hashes(html, "style"),
    }
    for directive, hashes in want.items():
        print(f"{directive}: {len(hashes)} inline block(s)")

    ok = True
    for name in args.headers:
        path = pathlib.Path(name)
        text = path.read_text(encoding="utf-8")
        for directive, hashes in want.items():
            have = directive_hashes(text, directive)
            if have == hashes:
                print(f"OK    {name} {directive}")
            else:
                ok = False
                print(f"DIFF  {name} {directive}")
                print(f"      in file : {have}")
                print(f"      expected: {hashes}")
        if args.fix:
            new_text = text
            for directive, hashes in want.items():
                new_text = rewrite_directive(new_text, directive, hashes)
            if new_text != text:
                path.write_text(new_text, encoding="utf-8")
                print(f"FIXED {name}")

    if ok:
        print("All hashes match, safe to deploy.")
        return 0
    print("Mismatch found." + ("" if args.fix else " Re-run with --fix to update."))
    return 0 if args.fix else 1


if __name__ == "__main__":
    sys.exit(main())
