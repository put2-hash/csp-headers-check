import base64
import hashlib
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from csp_headers_check import (
    check_headers,
    directive_hashes,
    effective_directive,
    fix_headers,
    inline_hashes,
    main,
    rewrite_directive,
)

HTML = """<html><head><style>body{color:red}</style>
<script src="app.js"></script>
<script>console.log("hi")</script></head></html>"""


def expected(block: str, algorithm: str = "sha256") -> str:
    digest = hashlib.new(algorithm, block.encode()).digest()
    return f"{algorithm}-" + base64.b64encode(digest).decode()


def headers_with(script_hash: str, style_hash: str) -> str:
    return (
        "/*\n"
        f"  Content-Security-Policy: script-src 'self' '{script_hash}'; "
        f"style-src 'self' '{style_hash}';\n"
    )


def test_inline_hashes_skip_external_scripts():
    assert inline_hashes(HTML, "script") == [expected('console.log("hi")')]
    assert inline_hashes(HTML, "style") == [expected("body{color:red}")]


def test_attribute_containing_gt_does_not_break_parsing():
    html = '<script data-note="a > b">go()</script>'
    assert inline_hashes(html, "script") == [expected("go()")]


def test_rewrite_keeps_other_sources():
    headers = "/*\n  Content-Security-Policy: script-src 'self' 'sha256-old='; style-src 'self';\n"
    new = [expected('console.log("hi")')]
    out = rewrite_directive(headers, "script-src", new)
    assert directive_hashes(out, "script-src") == new
    assert "'self'" in out
    assert "style-src 'self';" in out


def test_sha384_and_sha512_are_supported():
    headers = headers_with(
        expected('console.log("hi")', "sha384"),
        expected("body{color:red}", "sha512"),
    )
    assert check_headers(HTML, headers) == []


def test_fix_repairs_stale_hashes_and_verifies(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(headers_with("sha256-stale=", "sha256-stale="))
    assert main([str(page), str(headers)]) == 1
    assert main([str(page), str(headers), "--fix"]) == 0
    assert check_headers(HTML, headers.read_text()) == []


def test_fix_failure_still_exits_nonzero(tmp_path):
    # No CSP at all: --fix cannot invent a policy, so it must not pass.
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text("/*\n  X-Frame-Options: DENY\n")
    assert main([str(page), str(headers), "--fix"]) == 1


def test_multiple_policies_are_each_checked_and_fixed():
    good = headers_with(expected('console.log("hi")'), expected("body{color:red}"))
    bad = headers_with("sha256-stale=", "sha256-stale=").replace("/*", "/admin/*")
    combined = good + "\n" + bad
    assert check_headers(HTML, combined) != []
    assert check_headers(HTML, fix_headers(HTML, combined)) == []


def test_elem_directive_overrides_src():
    policy = "script-src 'self'; script-src-elem 'self' 'sha256-x=';"
    assert effective_directive(policy, "script") == "script-src-elem"
    headers = (
        "/*\n  Content-Security-Policy: "
        "script-src 'self' 'sha256-irrelevant='; "
        f"script-src-elem 'self' '{expected('console.log(' + chr(34) + 'hi' + chr(34) + ')')}'; "
        f"style-src 'self' '{expected('body{color:red}')}';\n"
    )
    # The script-src hash is irrelevant once script-src-elem governs elements.
    assert check_headers(HTML, headers) == []
