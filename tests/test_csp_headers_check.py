import base64
import hashlib
import pathlib
import sys
import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from csp_headers_check import (
    check_headers,
    directive_hashes,
    effective_directive,
    fix_headers,
    inline_blocks,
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
    out = rewrite_directive(headers, "script-src", new, prune=True)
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
    # Ambiguous multi-rule file: refused without an explicit pattern.
    try:
        check_headers(HTML, combined)
        raise AssertionError("should have refused")
    except ValueError:
        pass
    assert check_headers(HTML, combined, pattern="/admin/*") != []
    fixed = fix_headers(HTML, combined, pattern="/admin/*")
    assert check_headers(HTML, fixed, pattern="/admin/*") == []
    # The other rule is byte-identical: no cross-URL widening.
    assert fixed.startswith(good)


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


def test_script_inside_comment_is_ignored():
    html = "<!-- <script>evil()</script> --><script>real()</script>"
    assert inline_hashes(html, "script") == [expected("real()")]


def test_complex_attributes_and_abnormal_markup():
    html = (
        "<SCRIPT TYPE='text/javascript' data-x=\"1>2\">a()</SCRIPT>"
        "<script\n  async\n  src = 'ext.js' ></script>"
        "<style media=\"screen\">p{margin:0}</style>"
        "<script>unclosed()"
    )
    assert inline_hashes(html, "script") == [expected("a()")]
    assert inline_hashes(html, "style") == [expected("p{margin:0}")]


def test_hashes_match_known_vectors():
    # Independently computed digests of the literal block contents.
    for algorithm in ("sha256", "sha384", "sha512"):
        block = "console.log('vector')"
        assert inline_hashes(f"<script>{block}</script>", "script", algorithm) == [
            expected(block, algorithm)
        ]


def test_fix_only_touches_the_mismatched_directive(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    original = headers_with("sha256-stale=", expected("body{color:red}"))
    headers.write_text(original)
    assert main([str(page), str(headers), "--fix"]) == 0
    fixed = headers.read_text()
    # The already-correct style-src line is byte-identical afterwards.
    assert f"style-src 'self' '{expected('body{color:red}')}';" in fixed
    # Extra hashes are preserved by default (may serve other pages).
    assert "sha256-stale=" in fixed


def test_good_policy_unchanged_when_other_policy_fixed():
    good = headers_with(expected('console.log("hi")'), expected("body{color:red}"))
    bad = headers_with("sha256-stale=", "sha256-stale=").replace("/*", "/admin/*")
    fixed = fix_headers(HTML, good + "\n" + bad, pattern="/admin/*")
    assert fixed.startswith(good)
    assert check_headers(HTML, fixed, pattern="/admin/*") == []


def test_failed_fix_leaves_headers_file_intact(tmp_path, monkeypatch):
    import csp_headers_check as tool

    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    original = headers_with("sha256-stale=", "sha256-stale=")
    headers.write_text(original)

    def boom(*args, **kwargs):
        raise OSError("simulated interruption")

    monkeypatch.setattr(tool.os, "replace", boom)
    try:
        main([str(page), str(headers), "--fix"])
    except OSError:
        pass
    assert headers.read_text() == original
    # No temporary files are left behind either.
    assert [p.name for p in tmp_path.iterdir()] == ["_headers", "page.html"] or \
        sorted(p.name for p in tmp_path.iterdir()) == ["_headers", "page.html"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions/locking")
def test_atomic_write_preserves_permissions_and_symlink(tmp_path):
    import os
    import stat

    real = tmp_path / "real_headers"
    real.write_text(headers_with("sha256-stale=", "sha256-stale="))
    os.chmod(real, 0o640)
    link = tmp_path / "_headers"
    link.symlink_to(real)
    page = tmp_path / "page.html"
    page.write_text(HTML)

    assert main([str(page), str(link), "--fix"]) == 0
    # The symlink survives and still points at the (now fixed) target.
    assert link.is_symlink()
    assert check_headers(HTML, real.read_text()) == []
    # Permission bits of the original file are preserved.
    assert stat.S_IMODE(real.stat().st_mode) == 0o640


def test_temp_file_is_created_beside_the_target(tmp_path, monkeypatch):
    import os

    import csp_headers_check as tool

    seen = {}
    real_replace = os.replace

    def recording_replace(src, dst):
        seen["src_dir"] = pathlib.Path(src).parent
        seen["dst_dir"] = pathlib.Path(dst).parent
        return real_replace(src, dst)

    monkeypatch.setattr(tool.os, "replace", recording_replace)
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(headers_with("sha256-stale=", "sha256-stale="))
    assert main([str(page), str(headers), "--fix"]) == 0
    # Same directory => same filesystem => the rename is atomic.
    assert seen["src_dir"] == seen["dst_dir"] == tmp_path


def test_symlink_to_directory_or_dangling_is_refused(tmp_path):
    from csp_headers_check import write_atomically

    target_dir = tmp_path / "adir"
    target_dir.mkdir()
    link = tmp_path / "_headers"
    link.symlink_to(target_dir)
    try:
        write_atomically(link, "x")
        raise AssertionError("should have refused")
    except (ValueError, IsADirectoryError, OSError):
        pass
    assert target_dir.is_dir()

    dangling = tmp_path / "dangling"
    dangling.symlink_to(tmp_path / "does-not-exist")
    try:
        write_atomically(dangling, "x")
        raise AssertionError("should have refused")
    except OSError:
        pass
    assert not (tmp_path / "does-not-exist").exists()


def test_write_aborts_if_file_changed_underneath(tmp_path):
    from csp_headers_check import write_atomically

    headers = tmp_path / "_headers"
    headers.write_text("someone else's newer content")
    try:
        write_atomically(headers, "my fix", expected_original="stale content")
        raise AssertionError("should have aborted")
    except RuntimeError:
        pass
    assert headers.read_text() == "someone else's newer content"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["_headers"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions/locking")
def test_temp_file_starts_with_private_permissions(tmp_path, monkeypatch):
    import os
    import stat

    import csp_headers_check as tool

    modes = []
    real_chmod = os.chmod

    def recording_chmod(path, mode):
        if pathlib.Path(path).name.startswith("_headers."):
            modes.append(stat.S_IMODE(os.stat(path).st_mode))
        return real_chmod(path, mode)

    monkeypatch.setattr(tool.os, "chmod", recording_chmod)
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(headers_with("sha256-stale=", "sha256-stale="))
    os.chmod(headers, 0o644)
    assert main([str(page), str(headers), "--fix"]) == 0
    # Before the original mode is applied, the temp file is 0600 (mkstemp).
    assert modes == [0o600]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions/locking")
def test_concurrent_fix_processes_leave_a_valid_file(tmp_path):
    import subprocess
    import sys as _sys

    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(headers_with("sha256-stale=", "sha256-stale="))
    script = pathlib.Path(__file__).resolve().parent.parent / "csp_headers_check.py"
    procs = [
        subprocess.Popen(
            [_sys.executable, str(script), str(page), str(headers), "--fix"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(4)
    ]
    results = [proc.communicate(timeout=30) for proc in procs]
    # With the advisory lock, every cooperating process succeeds cleanly.
    assert [proc.returncode for proc in procs] == [0, 0, 0, 0], results
    # Whoever won the race, the result is complete and correct, never torn.
    assert check_headers(HTML, headers.read_text()) == []
    assert sorted(p.name for p in tmp_path.iterdir()) == ["_headers", "page.html"]


def test_directive_names_are_case_insensitive():
    headers = (
        "/*\n  Content-Security-Policy: "
        f"SCRIPT-SRC 'self' '{expected('console.log(' + chr(34) + 'hi' + chr(34) + ')')}'; "
        f"Style-Src 'self' '{expected('body{color:red}')}';\n"
    )
    assert check_headers(HTML, headers) == []
    stale = headers.replace(expected("body{color:red}"), "sha256-stale=")
    assert check_headers(HTML, stale) != []
    assert check_headers(HTML, fix_headers(HTML, stale)) == []


def test_base64url_hashes_are_recognised():
    import base64 as _b64
    import hashlib as _hl

    digest = _hl.sha256(b'console.log("hi")').digest()
    urlsafe = "sha256-" + _b64.urlsafe_b64encode(digest).decode()
    headers = headers_with(urlsafe, expected("body{color:red}"))
    assert check_headers(HTML, headers) == []


def test_final_directive_without_semicolon():
    headers = (
        "/*\n  Content-Security-Policy: "
        f"style-src 'self' '{expected('body{color:red}')}'; "
        "script-src 'self' 'sha256-stale='\n"
    )
    assert check_headers(HTML, headers) != []
    fixed = fix_headers(HTML, headers)
    assert check_headers(HTML, fixed) == []


def test_fix_preserves_extra_hashes_unless_pruning():
    other_page = expected("otherPage()")
    headers = headers_with("sha256-stale=", expected("body{color:red}")).replace(
        "sha256-stale=", other_page
    )
    fixed = fix_headers(HTML, headers)
    assert other_page in fixed  # may belong to another page: kept
    assert check_headers(HTML, fixed) == []
    pruned = fix_headers(HTML, headers, prune=True)
    assert other_page not in pruned
    assert check_headers(HTML, pruned) == []


def test_comma_separated_policy_list():
    good = (
        f"script-src 'self' '{expected('console.log(' + chr(34) + 'hi' + chr(34) + ')')}'; "
        f"style-src 'self' '{expected('body{color:red}')}'"
    )
    headers = f"/*\n  Content-Security-Policy: {good}, script-src 'sha256-stale='\n"
    # Second policy in the list is checked too, and it mismatches.
    assert check_headers(HTML, headers) != []


def test_fix_does_not_widen_other_url_rules():
    page_a = "<script>pageA()</script>"
    headers = (
        "/*\n"
        f"  Content-Security-Policy: script-src 'self' '{expected('pageA()')}';\n"
        "\n/admin/*\n"
        f"  Content-Security-Policy: script-src 'self' '{expected('admin()')}';\n"
    )
    # Without a pattern the tool refuses instead of guessing.
    try:
        fix_headers(page_a, headers)
        raise AssertionError("should have refused")
    except ValueError:
        pass
    fixed = fix_headers(page_a, headers, pattern="/*")
    assert fixed == headers  # already correct, admin rule untouched
    assert expected("pageA()") not in fixed.split("/admin/*")[1]


def test_prune_via_cli_without_mismatch(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    extra = expected("otherPage()")
    headers.write_text(
        "/*\n  Content-Security-Policy: "
        f"script-src 'self' '{expected('console.log(' + chr(34) + 'hi' + chr(34) + ')')}' '{extra}'; "
        f"style-src 'self' '{expected('body{color:red}')}';\n"
    )
    assert main([str(page), str(headers), "--fix", "--prune"]) == 0
    assert extra not in headers.read_text()


def test_no_semicolon_directive_across_multiple_rules():
    headers = (
        "/*\n"
        "  Content-Security-Policy: script-src 'self' 'sha256-stale='\n"
        "\n/admin/*\n"
        f"  Content-Security-Policy: script-src 'self' '{expected('admin()')}'\n"
    )
    fixed = fix_headers(HTML, headers, pattern="/*")
    assert check_headers(HTML, fixed, pattern="/*") == []
    # The admin rule, including its missing semicolon, is untouched.
    assert fixed.split("/admin/*")[1] == headers.split("/admin/*")[1]


def test_cli_refuses_ambiguous_multi_rule_fix(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(
        "/*\n  Content-Security-Policy: script-src 'sha256-stale=';\n"
        "\n/admin/*\n  Content-Security-Policy: script-src 'sha256-stale=';\n"
    )
    assert main([str(page), str(headers), "--fix"]) == 2
    assert "sha256-stale=" in headers.read_text()
    assert main([str(page), str(headers), "--fix", "--pattern", "/*", "--allow-overlap"]) == 0


def test_fix_repairs_every_policy_in_comma_list(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(
        "/*\n  Content-Security-Policy: "
        "script-src 'self' 'sha256-stale='; "
        f"style-src 'self' '{expected('body{color:red}')}', "
        "script-src 'self' 'sha256-stale2='; "
        f"style-src 'self' '{expected('body{color:red}')}'\n"
    )
    assert main([str(page), str(headers), "--fix"]) == 0
    assert check_headers(HTML, headers.read_text()) == []


def test_policies_with_different_algorithms_stay_independent(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(
        "/*\n  Content-Security-Policy: "
        "script-src 'self' 'sha256-stale='; "
        f"style-src 'self' '{expected('body{color:red}')}', "
        "script-src 'self' 'sha512-stale='; "
        f"style-src 'self' '{expected('body{color:red}')}'\n"
    )
    assert main([str(page), str(headers), "--fix"]) == 0
    policy1, policy2 = headers.read_text().split(", ", 1)
    script_hash_256 = expected('console.log("hi")', "sha256")
    script_hash_512 = expected('console.log("hi")', "sha512")
    # Each policy receives only its own algorithm's hash.
    assert script_hash_256 in policy1
    assert script_hash_512 not in policy1
    assert script_hash_512 in policy2
    assert script_hash_256 not in policy2
    assert check_headers(HTML, headers.read_text()) == []


def test_unsafe_inline_active_warns_and_fix_leaves_it_unchanged(tmp_path, capsys):
    page = tmp_path / "page.html"
    page.write_text(HTML + '<button onclick="b()">x</button>')
    headers = tmp_path / "_headers"
    original = (
        "/*\n  Content-Security-Policy: script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'\n"
    )
    headers.write_text(original)
    assert main([str(page), str(headers)]) == 0
    out = capsys.readouterr().out
    assert "WARN" in out
    assert "All detected CSP hashes match." not in out
    assert main([str(page), str(headers), "--fix"]) == 0
    assert headers.read_text() == original


def test_unsafe_inline_with_existing_hash_is_validated_normally(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(
        "/*\n  Content-Security-Policy: "
        "script-src 'unsafe-inline' 'sha256-stale='; "
        f"style-src 'self' '{expected('body{color:red}')}'\n"
    )
    # Browser already ignores 'unsafe-inline' here, so fixing is safe.
    assert main([str(page), str(headers), "--fix"]) == 0
    assert expected('console.log("hi")') in headers.read_text()


def test_strict_dynamic_makes_unsafe_inline_inactive_for_scripts(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(
        "/*\n  Content-Security-Policy: "
        "script-src 'unsafe-inline' 'strict-dynamic'; "
        f"style-src 'self' '{expected('body{color:red}')}'\n"
    )
    assert main([str(page), str(headers)]) == 1
    assert main([str(page), str(headers), "--fix"]) == 0
    assert expected('console.log("hi")') in headers.read_text()


def test_default_src_strict_dynamic_conflict_refuses_fix(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    original = (
        "/*\n  Content-Security-Policy: "
        "default-src 'self' 'unsafe-inline' 'strict-dynamic'\n"
    )
    headers.write_text(original)
    # Style is allowed, script is not; adding the script hash would
    # disable 'unsafe-inline' for style too. Refuse, exit 1.
    assert main([str(page), str(headers), "--fix"]) == 1
    assert headers.read_text() == original


def test_default_src_fix_prune_aggregates_script_and_style(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(
        "/*\n  Content-Security-Policy: default-src 'self' 'sha256-stale='\n"
    )
    assert main([str(page), str(headers), "--fix", "--prune"]) == 0
    text = headers.read_text()
    assert expected('console.log("hi")') in text
    assert expected('body{color:red}') in text
    assert "sha256-stale=" not in text
    assert check_headers(HTML, text) == []


def test_fix_prune_unsafe_inline_byte_identical(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    original = (
        "/*\n  Content-Security-Policy: script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'\n"
    )
    headers.write_bytes(original.encode())
    assert main([str(page), str(headers), "--fix", "--prune"]) == 0
    assert headers.read_bytes() == original.encode()


def test_comma_policies_unsafe_inline_and_stale_hash(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(
        "/*\n  Content-Security-Policy: "
        "script-src 'unsafe-inline'; "
        f"style-src 'self' '{expected('body{color:red}')}', "
        "script-src 'self' 'sha256-stale='; "
        f"style-src 'self' '{expected('body{color:red}')}'\n"
    )
    assert main([str(page), str(headers), "--fix"]) == 0
    policy1, policy2 = headers.read_text().split(", ", 1)
    assert "'unsafe-inline'" in policy1
    assert expected('console.log("hi")') not in policy1
    assert expected('console.log("hi")') in policy2


def test_fix_is_idempotent(tmp_path):
    page = tmp_path / "page.html"
    page.write_text(HTML)
    headers = tmp_path / "_headers"
    headers.write_text(
        "/*\n  Content-Security-Policy: default-src 'self'\n"
    )
    assert main([str(page), str(headers), "--fix", "--prune"]) == 0
    once = headers.read_bytes()
    assert main([str(page), str(headers), "--fix", "--prune"]) == 0
    assert headers.read_bytes() == once


@pytest.mark.parametrize("kind", ["importmap", "speculationrules", "module", "Text/JavaScript"])
def test_csp_governed_script_types_are_hashed(kind):
    assert inline_hashes(f'<script type="{kind}">{{}}</script>', "script") == [expected("{}")]


def test_json_ld_data_block_is_not_hashed():
    assert inline_hashes('<script type="application/ld+json">{}</script>', "script") == []


def test_nonce_attribute_does_not_hide_block_from_check():
    headers = "/*\n  Content-Security-Policy: script-src 'self';\n"
    assert check_headers('<script nonce="abc">a()</script>', headers)


def test_unclosed_style_is_hashed_but_unclosed_script_is_not():
    assert inline_hashes("<style>p{}", "style") == [expected("p{}")]
    assert inline_hashes("<script>a()", "script") == []


def test_prune_refuses_to_reenable_unsafe_inline(tmp_path):
    page = tmp_path / "page.html"
    page.write_text("<p>no inline blocks</p>")
    headers = tmp_path / "_headers"
    original = ("/*\n  Content-Security-Policy: script-src 'self' 'unsafe-inline' "
                f"'{expected('old()')}';\n")
    headers.write_bytes(original.encode())
    assert main([str(page), str(headers), "--fix", "--prune"]) == 2
    assert headers.read_bytes() == original.encode()


def test_prune_still_removes_last_hash_without_unsafe_inline():
    policy = f"/*\n  Content-Security-Policy: script-src 'self' '{expected('old()')}';\n"
    assert "sha256-" not in fix_headers("<p></p>", policy, prune=True)


def test_prune_with_strict_dynamic_keeps_unsafe_inline_inactive():
    policy = ("/*\n  Content-Security-Policy: script-src 'unsafe-inline' "
              f"'strict-dynamic' '{expected('old()')}';\n")
    assert "sha256-" not in fix_headers("<p></p>", policy, prune=True)


@pytest.mark.parametrize("bad", ["'nonce-'", "'sha256-abc$x'"])
def test_malformed_source_does_not_disable_unsafe_inline(tmp_path, bad):
    page = tmp_path / "page.html"; page.write_text("<p></p>")
    headers = tmp_path / "_headers"
    original = ("/*\n  Content-Security-Policy: script-src 'unsafe-inline' "
                f"{bad} '{expected('old()')}';\n")
    headers.write_bytes(original.encode())
    assert main([str(page), str(headers), "--fix", "--prune"]) == 2
    assert headers.read_bytes() == original.encode()


def test_non_utf8_page_is_refused_and_nothing_is_written(tmp_path):
    page = tmp_path / "page.html"
    page.write_bytes(b'<script>t="caf\xe9"</script>')
    headers = tmp_path / "_headers"
    original = b"/*\n  Content-Security-Policy: script-src 'self';\n"
    headers.write_bytes(original)
    assert main([str(page), str(headers), "--fix"]) == 2
    assert headers.read_bytes() == original


def test_overlapping_rules_are_refused_without_allow_overlap(tmp_path, capsys):
    page = tmp_path / "page.html"; page.write_text("<script>a()</script>")
    headers = tmp_path / "_headers"
    original = ("/*\n  Content-Security-Policy: script-src 'self';\n\n"
                "/admin/*\n  Content-Security-Policy: script-src "
                f"'{expected('a()')}';\n").encode()
    headers.write_bytes(original)
    args = [str(page), str(headers), "--pattern", "/admin/*"]
    assert main(args) == 2
    assert main(args + ["--fix"]) == 2
    assert headers.read_bytes() == original
    capsys.readouterr()
    assert main(args + ["--allow-overlap"]) == 0
    assert "only rule /admin/* is checked" in capsys.readouterr().out


@pytest.mark.parametrize("bad", ["'nonce-'", "'sha256-abc$x'"])
def test_fix_does_not_disable_unsafe_inline_next_to_malformed_source(tmp_path, bad):
    page = tmp_path / "page.html"; page.write_text("<script>a()</script>")
    headers = tmp_path / "_headers"
    original = f"/*\n  Content-Security-Policy: script-src 'unsafe-inline' {bad};\n".encode()
    headers.write_bytes(original)
    assert main([str(page), str(headers), "--fix"]) == 0
    assert headers.read_bytes() == original


def test_allow_overlap_judges_and_fixes_only_the_selected_rule(tmp_path):
    page = tmp_path / "page.html"
    page.write_text("<script>a()</script>")
    headers = tmp_path / "_headers"
    other = "/*\n  Content-Security-Policy: script-src 'self';\n\n"
    original = other + "/admin/*\n  Content-Security-Policy: script-src 'self';\n"
    headers.write_bytes(original.encode())
    args = [str(page), str(headers), "--pattern", "/admin/*", "--allow-overlap"]
    assert main(args) == 1
    assert headers.read_bytes() == original.encode()
    assert main(args + ["--fix"]) == 0
    fixed = headers.read_bytes().decode()
    assert fixed.replace("\r\n", "\n").startswith(other)
    assert expected("a()") in fixed[len(other):]


def test_rule_without_csp_does_not_require_allow_overlap(tmp_path):
    page = tmp_path / "page.html"
    page.write_text("<script>a()</script>")
    headers = tmp_path / "_headers"
    headers.write_text(
        "/*\n  X-Frame-Options: DENY\n\n"
        "/admin/*\n  Content-Security-Policy: script-src "
        f"'{expected('a()')}';\n"
    )
    assert main([str(page), str(headers), "--pattern", "/admin/*"]) == 0
