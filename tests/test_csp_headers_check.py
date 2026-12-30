import base64
import hashlib
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from csp_headers_check import directive_hashes, inline_hashes, rewrite_directive

HTML = """<html><head><style>body{color:red}</style>
<script src="app.js"></script>
<script>console.log("hi")</script></head></html>"""


def expected(block: str) -> str:
    return "sha256-" + base64.b64encode(
        hashlib.sha256(block.encode()).digest()).decode()


def test_inline_hashes_skip_external_scripts():
    assert inline_hashes(HTML, "script") == [expected('console.log("hi")')]
    assert inline_hashes(HTML, "style") == [expected("body{color:red}")]


def test_rewrite_keeps_other_sources():
    headers = "/*\n  Content-Security-Policy: script-src 'self' 'sha256-old='; style-src 'self';\n"
    new = [expected('console.log("hi")')]
    out = rewrite_directive(headers, "script-src", new)
    assert directive_hashes(out, "script-src") == new
    assert "'self'" in out
    assert "style-src 'self';" in out
