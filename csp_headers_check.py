#!/usr/bin/env python3
"""Check (and optionally fix) CSP hashes for inline script/style blocks.

Static sites served with a strict Content-Security-Policy often pin every
inline <script>/<style> block by its hash, e.g. in a Cloudflare Pages
`_headers` file. Edit one character of an inline block and its hash no
longer matches: the browser silently blocks that block and the page looks
broken even though the HTML is fine.

Usage:
  python3 csp_headers_check.py page.html _headers
  python3 csp_headers_check.py page.html _headers --fix
  python3 csp_headers_check.py page.html _headers1 _headers2

Exit code 0 when every detected hash matches (after fixing, when --fix is
given), 1 when a mismatch remains. No dependencies beyond the Python 3
standard library.
"""
import argparse
import base64
import hashlib
import os
import pathlib
import re
import sys
import tempfile
from html.parser import HTMLParser

ALGORITHMS = ("sha256", "sha384", "sha512")
_HASH_RE = r"'(sha(?:256|384|512)-[A-Za-z0-9+/_=-]+)'"


class _InlineBlockParser(HTMLParser):
    """Collect the raw text of inline <script>/<style> elements.

    HTMLParser treats script/style content as raw text (CDATA mode), so
    markup-looking text inside them is preserved as-is, matching how a
    browser reads those blocks. External scripts (with a src attribute)
    are skipped; they are governed by host sources, not hashes.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.blocks: dict[str, list[str]] = {"script": [], "style": []}
        self._current: str | None = None
        self._chunks: list[str] = []

    _CSP_SCRIPT_TYPES = {"", "module", "importmap", "speculationrules"} | {
        f"{prefix}/{name}"
        for prefix, names in (
            ("application", "ecmascript javascript x-ecmascript x-javascript"),
            ("text", "ecmascript javascript javascript1.0 javascript1.1 "
                     "javascript1.2 javascript1.3 javascript1.4 javascript1.5 "
                     "jscript livescript x-ecmascript x-javascript"),
        )
        for name in names.split()
    }

    def handle_starttag(self, tag, attrs):
        if tag in self.blocks:
            attr = {name: (value or "") for name, value in attrs}
            if tag == "script" and "src" in attr:
                return
            if tag == "script" and attr.get("type", "").strip().lower() not in self._CSP_SCRIPT_TYPES:
                return  # data block: not subject to CSP
            if tag == "style" and attr.get("type", "text/css").strip().lower() not in ("", "text/css"):
                return
            self._current = tag
            self._chunks = []

    def handle_data(self, data):
        if self._current is not None:
            self._chunks.append(data)

    def handle_endtag(self, tag):
        if tag == self._current:
            self.blocks[tag].append("".join(self._chunks))
            self._current = None
            self._chunks = []


def inline_blocks(html: str, tag: str) -> list[str]:
    """Raw text of every inline <tag> block (external src= skipped)."""
    parser = _InlineBlockParser()
    parser.feed(html)
    parser.close()
    if parser._current == "style":  # unclosed style still applies
        pending = getattr(parser, "rawdata", "") or ""
        parser.blocks["style"].append("".join(parser._chunks) + pending)
        parser._current = None
    return parser.blocks[tag]


def hash_block(block: str, algorithm: str = "sha256") -> str:
    digest = hashlib.new(algorithm, block.encode()).digest()
    return f"{algorithm}-" + base64.b64encode(digest).decode()


def inline_hashes(html: str, tag: str, algorithm: str = "sha256") -> list[str]:
    """CSP hashes of inline <tag> blocks, in document order."""
    return [hash_block(b, algorithm) for b in inline_blocks(html, tag)]


def normalize_hash(value: str) -> str:
    """Canonical form of a CSP hash source.

    CSP accepts base64url ('-'/'_') as well as standard base64; browsers
    compare the decoded digest, so normalize to standard base64 here.
    """
    algorithm, _, encoded = value.partition("-")
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except Exception:
        return value
    return f"{algorithm}-" + base64.b64encode(raw).decode()


def directive_hashes(policy: str, directive: str) -> list[str]:
    """All hash sources declared for one directive in a CSP policy string."""
    m = re.search(rf"(?<![-\w]){re.escape(directive)}\s+([^;,]+)", policy, re.I)
    if not m:
        return []
    return [normalize_hash(h) for h in re.findall(_HASH_RE, m.group(1))]


def directive_sources(policy: str, directive: str) -> list[str]:
    """Source expressions declared for one directive, lower-cased."""
    m = re.search(rf"(?<![-\w]){re.escape(directive)}\s+([^;,]+)", policy, re.I)
    if not m:
        return []
    return [token.lower() for token in m.group(1).split()]


def unsafe_inline_active(policy: str, directive: str, tag: str) -> bool:
    """Whether 'unsafe-inline' actually permits inline <tag> elements.

    Browsers ignore 'unsafe-inline' when the directive also carries a
    hash or nonce source, and for scripts also when it carries
    'strict-dynamic'. Only then is adding a hash behaviour-preserving;
    while 'unsafe-inline' is active, adding one would silently disable
    it and break inline event handlers / style attributes, which this
    tool does not hash.
    """
    sources = directive_sources(policy, directive)
    if "'unsafe-inline'" not in sources:
        return False
    if any(re.fullmatch(r"'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'",
                        src) for src in sources):
        return False
    if tag == "script" and "'strict-dynamic'" in sources:
        return False
    return True


def has_directive(policy: str, directive: str) -> bool:
    return re.search(rf"(?<![-\w]){re.escape(directive)}(?:\s|;|,|$)", policy, re.I) is not None


def effective_directive(policy: str, tag: str) -> str | None:
    """Directive that actually governs inline <tag> elements.

    CSP fallback order for elements: <tag>-src-elem, then <tag>-src, then
    default-src. Returns None when the policy sets none of them.
    """
    for directive in (f"{tag}-src-elem", f"{tag}-src", "default-src"):
        if has_directive(policy, directive):
            return directive
    return None


def csp_policies(headers: str) -> list[str]:
    """Every Content-Security-Policy value in a _headers file.

    A _headers file can carry several rule blocks (per URL pattern), each
    with its own policy; each one is checked separately.
    """
    policies = []
    for line in headers.splitlines():
        m = re.match(
            r"\s*Content-Security-Policy(?:-Report-Only)?\s*:\s*(.+?)\s*$",
            line,
            re.I,
        )
        if m:
            # A header value may carry a comma-separated policy list;
            # commas inside quoted sources do not separate policies.
            policies.extend(
                part.strip()
                for part in re.split(r",(?=(?:[^']*'[^']*')*[^']*$)", m.group(1))
                if part.strip()
            )
    return policies


def rewrite_directive(
    headers: str, directive: str, new: list[str], prune: bool = False
) -> str:
    """Ensure a directive carries the given hashes, everywhere it appears.

    Other sources in the directive (such as 'self') are preserved. Hashes
    already present but not in `new` are kept by default: they may belong
    to another page sharing the policy, and this tool cannot know they are
    stale. Pass prune=True to remove them explicitly. A directive at the
    end of a policy without a trailing semicolon is handled.
    """
    def repl(m: re.Match) -> str:
        existing = [normalize_hash(h) for h in re.findall(_HASH_RE, m.group(2))]
        kept = [] if prune else [h for h in existing if h not in new]
        final = kept + [h for h in new if h not in kept]
        if sorted(existing) == sorted(final):
            return m.group(0)  # already correct: leave bytes untouched
        rest = re.sub(r"'(?:sha(?:256|384|512)-[A-Za-z0-9+/_=-]+)'\s*", "",
                      m.group(2)).strip()
        joined = " ".join(f"'{h}'" for h in final)
        tail = f" {rest}" if rest else ""
        return f"{m.group(1)}{joined}{tail}{m.group(3)}"

    # Rewrite line by line so a directive without a trailing semicolon
    # cannot absorb following headers or rules, and only the first
    # occurrence per policy (browsers ignore duplicate directives).
    out_lines = []
    for line in headers.splitlines(keepends=True):
        if re.search(rf"(?<![-\w]){re.escape(directive)}\s", line, re.I):
            # A header line may carry a comma-separated policy list:
            # rewrite the first occurrence within each policy segment.
            segments = re.split(r"(,(?=(?:[^']*'[^']*')*[^']*$))", line)
            line = "".join(
                re.sub(
                    rf"({re.escape(directive)}\s+)([^;,\r\n]+)(;|$)",
                    repl,
                    segment,
                    count=1,
                    flags=re.I | re.M,
                )
                if not segment.startswith(",")
                else segment
                for segment in segments
            )
        out_lines.append(line)
    return "".join(out_lines)


def rewrite_directive_for_blocks(
    headers: str, directive: str, blocks_by_tag: dict[str, list[str]],
    prune: bool = False
) -> str:
    """Rewrite a directive policy by policy, never mixing policies.

    Each comma-separated policy segment gets expected hashes computed
    from the algorithms that segment itself declares, so a sha512 policy
    never receives sha256 hashes (or vice versa) from a sibling policy.
    When script and style both fall back to the same directive (for
    example only default-src is set), their blocks are aggregated and
    written in a single pass, so one tag's rewrite cannot clobber the
    other's hashes. Segments where 'unsafe-inline' is still active are
    left untouched: adding a hash there would disable it.
    """
    def repl_for(segment: str):
        tags = [tag for tag in ("script", "style")
                if effective_directive(segment, tag) == directive]
        if not tags:
            return None
        active = {tag: unsafe_inline_active(segment, directive, tag)
                  for tag in tags}
        if all(active.values()):
            return None  # hash-protected is opt-in; do not disable it
        blocks = [b for tag in tags for b in blocks_by_tag[tag]]

        def repl(m: re.Match) -> str:
            existing = [normalize_hash(h)
                        for h in re.findall(_HASH_RE, m.group(2))]
            new = expected_hashes(blocks, existing)
            if any(active.values()) and not set(new) <= set(existing):
                # Mixed outcome (e.g. default-src with 'strict-dynamic':
                # style allowed, script not). Adding the script hash
                # would disable 'unsafe-inline' for style too; refuse
                # and let the caller report the mismatch.
                return m.group(0)
            kept = [] if prune else [h for h in existing if h not in new]
            final = kept + [h for h in new if h not in kept]
            if sorted(existing) == sorted(final):
                return m.group(0)
            rest = re.sub(r"'(?:sha(?:256|384|512)-[A-Za-z0-9+/_=-]+)'\s*",
                          "", m.group(2)).strip()
            joined = " ".join(f"'{h}'" for h in final)
            tail = f" {rest}" if rest else ""
            result = f"{m.group(1)}{joined}{tail}{m.group(3)}"
            updated = m.string[:m.start()] + result + m.string[m.end():]
            if any(not active[tag]
                   and unsafe_inline_active(updated, directive, tag)
                   for tag in tags):
                raise ValueError(
                    f"refusing to prune {directive}: removing its last hash "
                    "would re-enable 'unsafe-inline'. Remove 'unsafe-inline' "
                    "or edit the policy by hand")
            return result

        return repl

    out_lines = []
    for line in headers.splitlines(keepends=True):
        if re.search(rf"(?<![-\w]){re.escape(directive)}\s", line, re.I):
            segments = re.split(r"(,(?=(?:[^']*'[^']*')*[^']*$))", line)
            rewritten = []
            for segment in segments:
                if segment.startswith(","):
                    rewritten.append(segment)
                    continue
                repl = repl_for(segment)
                rewritten.append(
                    segment if repl is None else re.sub(
                        rf"({re.escape(directive)}\s+)([^;,\r\n]+)(;|$)",
                        repl, segment, count=1, flags=re.I | re.M,
                    )
                )
            line = "".join(rewritten)
        out_lines.append(line)
    return "".join(out_lines)


def expected_hashes(blocks: list[str], declared: list[str]) -> list[str]:
    """Hashes the blocks should have, in the algorithms already declared.

    When the policy declares no hash yet, sha256 is used.
    """
    algorithms = sorted({h.split("-", 1)[0] for h in declared}) or ["sha256"]
    return [hash_block(b, algo) for algo in algorithms for b in blocks]


def rule_patterns(headers: str) -> list[str]:
    """URL patterns of rule blocks that carry a CSP policy, in order."""
    patterns: list[str] = []
    current = "/*"
    for line in headers.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            current = line.strip()
        elif re.match(
            r"\s*Content-Security-Policy(?:-Report-Only)?\s*:", line, re.I
        ):
            if current not in patterns:
                patterns.append(current)
    return patterns


def _select_pattern(headers: str, pattern: str | None) -> str:
    """Resolve which URL rule the HTML belongs to, refusing ambiguity.

    Adding one page's hashes to another URL rule's policy would widen
    that rule's CSP, so with several rules the caller must say which
    rule the HTML is for.
    """
    patterns = rule_patterns(headers)
    if pattern is not None:
        if pattern not in patterns:
            raise ValueError(
                f"no CSP rule for pattern {pattern!r}; found {patterns}"
            )
        return pattern
    if len(patterns) > 1:
        raise ValueError(
            f"_headers has several CSP rules {patterns}; "
            "pass --pattern to say which rule this HTML belongs to"
        )
    return patterns[0] if patterns else "/*"


def _policies_for_pattern(headers: str, pattern: str) -> list[str]:
    policies: list[str] = []
    current = "/*"
    for line in headers.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            current = line.strip()
        elif current == pattern:
            policies.extend(csp_policies(line))
    return policies


def check_report(
    html: str, headers: str, pattern: str | None = None
) -> tuple[list[tuple[str, str, list[str], list[str]]], list[str]]:
    """Return (mismatches, warnings) for the selected URL rule.

    A mismatch is (directive, tags, declared, expected); tags sharing
    one effective directive are aggregated, so script and style falling
    back to default-src are judged on their combined hashes. A warning
    names a directive where 'unsafe-inline' is still active: inline
    blocks are permitted there, but not hash-protected, and this tool
    will not add a hash that would silently disable 'unsafe-inline'.
    """
    selected = _select_pattern(headers, pattern)
    blocks = {tag: inline_blocks(html, tag) for tag in ("script", "style")}
    mismatches = []
    warnings = []
    for policy in _policies_for_pattern(headers, selected):
        groups: dict[str, list[str]] = {}
        for tag in ("script", "style"):
            directive = effective_directive(policy, tag)
            if directive is not None:
                groups.setdefault(directive, []).append(tag)
        for directive, tags in groups.items():
            active = {tag: unsafe_inline_active(policy, directive, tag)
                      for tag in tags}
            if all(active.values()):
                if any(blocks[tag] for tag in tags):
                    warnings.append(directive)
                continue
            declared = directive_hashes(policy, directive)
            combined = [b for tag in tags for b in blocks[tag]]
            expected = expected_hashes(combined, declared)
            if not set(expected) <= set(declared):
                mismatches.append(
                    (directive, "+".join(tags), declared, expected))
    return mismatches, warnings


def check_headers(
    html: str, headers: str, pattern: str | None = None
) -> list[tuple[str, str, list[str], list[str]]]:
    """Return (directive, tag, declared, expected) for every mismatch."""
    return check_report(html, headers, pattern=pattern)[0]


def fix_headers(
    html: str, headers: str, prune: bool = False, pattern: str | None = None
) -> str:
    """Add missing hashes to the selected URL rule's policy only.

    Other rules are left byte-identical: their HTML was not checked, so
    widening their policy would be unsafe. With several rules and no
    pattern given, this refuses rather than guessing.
    """
    selected = _select_pattern(headers, pattern)
    blocks = {tag: inline_blocks(html, tag) for tag in ("script", "style")}
    policies = _policies_for_pattern(headers, selected)

    # Split the file into the selected rule's lines and everything else,
    # rewrite only the selected part, then reassemble in order.
    segments: list[tuple[bool, str]] = []
    current = "/*"
    for line in headers.splitlines(keepends=True):
        if line and not line[0].isspace() and not line.startswith("#"):
            current = line.strip()
        segments.append((current == selected, line))
    selected_text = "".join(line for keep, line in segments if keep)

    directives = {
        effective_directive(policy, tag)
        for policy in policies for tag in ("script", "style")
    } - {None}
    for directive in directives:
        selected_text = rewrite_directive_for_blocks(
            selected_text, directive, blocks, prune=prune
        )

    out: list[str] = []
    selected_lines = iter(selected_text.splitlines(keepends=True))
    for keep, line in segments:
        out.append(next(selected_lines) if keep else line)
    return "".join(out)


def write_atomically(
    path: pathlib.Path, text: str, expected_original: str | None = None
) -> None:
    """Replace a file's contents without risking a half-written file.

    The new content goes to a temporary file in the same directory (hence
    the same filesystem, so the final rename is atomic) and is then renamed
    over the original: an interrupted run leaves either the old file or the
    complete new one, never a truncated mix, and the temporary file is
    removed on any failure. mkstemp creates the temporary file with mode
    0600, so its contents are private until the original permission bits
    are applied immediately before the rename.

    If `path` is a symlink, the link itself is kept and its target is
    replaced instead, so the write never silently turns a link into a
    regular file. The target must be an existing regular file: dangling
    links and links to directories or devices are refused. Just before
    the rename, the target is re-checked (same inode, not swapped for a
    symlink, content unchanged when `expected_original` is given); if it
    changed underneath us, the write is aborted instead of overwriting
    someone else's update. Note the rename itself never follows a symlink
    at the destination, so a swapped-in link cannot redirect the write to
    an arbitrary file. The original permission bits (and ownership, where
    the process may set it) are carried over to the replacement.
    """
    import stat as stat_module

    target = pathlib.Path(os.path.realpath(path)) if path.is_symlink() else path
    original = target.stat()  # raises for a dangling symlink target
    if not stat_module.S_ISREG(original.st_mode):
        raise ValueError(f"refusing to replace non-regular file: {target}")
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=target.name + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            tmp.write(text)
            tmp.flush()
            os.fsync(tmp.fileno())
        # Re-validate immediately before replacing (TOCTOU guard).
        current = target.lstat()
        if (
            stat_module.S_ISLNK(current.st_mode)
            or current.st_ino != original.st_ino
            or current.st_dev != original.st_dev
        ):
            raise RuntimeError(f"{target} changed during write; aborting")
        if (
            expected_original is not None
            and target.read_text(encoding="utf-8") != expected_original
        ):
            raise RuntimeError(f"{target} changed during write; aborting")
        try:
            os.chown(tmp_name, original.st_uid, original.st_gid)
        except (OSError, AttributeError):
            pass  # not permitted (e.g. unprivileged user); mode still kept
        # chmod after chown: chown can clear setuid/setgid bits.
        os.chmod(tmp_name, original.st_mode & 0o7777)
        os.replace(tmp_name, target)
        # fsync the directory so the rename itself survives a crash.
        try:
            dir_fd = os.open(target.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class _DirectoryLock:
    """Advisory exclusive lock on a directory, for cooperating processes.

    Held from before reading a _headers file until its replacement is
    done, so two --fix runs cannot interleave. Writers that ignore the
    lock can still race; the inode/content re-check narrows that window
    but cannot close it.
    """

    def __init__(self, directory: pathlib.Path):
        self._directory = directory
        self._fd = None

    def __enter__(self):
        try:
            import fcntl
        except ImportError:
            print(
                "warning: advisory locking is unavailable on this platform "
                "(POSIX only); concurrent --fix runs are not coordinated",
                file=sys.stderr,
            )
            return self
        self._fd = os.open(self._directory, os.O_RDONLY)
        fcntl.flock(self._fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("html", help="HTML file with inline script/style blocks")
    parser.add_argument("headers", nargs="+", help="_headers file(s) to check")
    parser.add_argument("--fix", action="store_true",
                        help="add missing hashes to the _headers file(s)")
    parser.add_argument("--pattern", default=None,
                        help="URL rule pattern the HTML belongs to "
                             "(required when _headers has several CSP rules)")
    parser.add_argument("--prune", action="store_true",
                        help="with --fix, also remove hashes not in the HTML "
                             "(they may belong to other pages; opt-in only)")
    parser.add_argument("--allow-overlap", action="store_true",
                        help="check only the --pattern rule although other "
                             "rules with a CSP may also apply to the page")
    args = parser.parse_args(argv)

    try:
        html = pathlib.Path(args.html).read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        print(f"error: {args.html} is not valid UTF-8 ({exc.reason} at byte "
              f"{exc.start}); convert it before checking", file=sys.stderr)
        return 2
    for tag in ("script", "style"):
        print(f"{tag}: {len(inline_blocks(html, tag))} inline block(s)")
    if re.search(r"<meta[^>]+http-equiv\s*=\s*['\"]?content-security-policy", html, re.I):
        print("WARN  page also carries a CSP <meta> tag, which this tool "
              "does not check; browsers enforce it too")
    if re.search(r"<svg[\s>]", html, re.I) and re.search(r"<script[\s>/]", html, re.I):
        print("WARN  inline SVG present; scripts inside SVG are not "
              "reliably parsed by this tool")

    ok = True
    try:
        return _run(args, html)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _run(args, html: str) -> int:
    ok = True
    warned = 0
    for name in args.headers:
        with _DirectoryLock(pathlib.Path(name).resolve().parent):
            path = pathlib.Path(name)
            text = path.read_text(encoding="utf-8")
            if not csp_policies(text):
                ok = False
                print(f"DIFF  {name}: no Content-Security-Policy found")
                continue
            mismatches, warnings = check_report(
                html, text, pattern=args.pattern)
            others = [p for p in rule_patterns(text) if p != args.pattern]
            if args.pattern in rule_patterns(text) and others:
                note = (f"only rule {args.pattern} is checked, but rules "
                        f"{others} also carry a CSP. Cloudflare Pages applies "
                        "every matching rule, so they can still block the page")
                if not args.allow_overlap:
                    print(f"ERROR {name}: {note}. Pass --allow-overlap once "
                          "you have verified they do not apply")
                    return 2
                print(f"WARN  {name}: {note}")
            for directive in warnings:
                verb = "SKIP" if args.fix else "WARN"
                print(f"{verb}  {name} {directive}: 'unsafe-inline' is "
                      "active and not hash-protected; left unchanged "
                      "because adding a hash would disable it")
                warned += 1
            for directive, _tag, declared, expected in mismatches:
                print(f"DIFF  {name} {directive}")
                print(f"      in file : {declared}")
                print(f"      expected: {expected}")
            if args.fix and (mismatches or args.prune):
                try:
                    new_text = fix_headers(html, text, prune=args.prune, pattern=args.pattern)
                except ValueError as exc:
                    print(f"ERROR {name}: {exc}")
                    return 2
                if new_text != text:
                    write_atomically(path, new_text, expected_original=text)
                    print(f"FIXED {name}")
                # Verify the fix actually landed; never report success blind.
                remaining = check_headers(html, path.read_text(encoding="utf-8"), pattern=args.pattern)
                if remaining:
                    ok = False
                    print(f"STILL MISMATCHED {name}: "
                          f"{[d for d, *_ in remaining]}")
                    if any(d == "default-src" for d, *_ in remaining):
                        print("      hint: one directive cannot give "
                              "script and style different outcomes; "
                              "separate script-src and style-src "
                              "directives")
                else:
                    print(f"OK    {name} (after fix)")
            elif mismatches:
                ok = False
            else:
                print(f"OK    {name}")

    if ok:
        if warned:
            print(f"No stale hashes; {warned} directive(s) not "
                  "hash-protected (WARN).")
        else:
            print("All detected CSP hashes match.")
        return 0
    print("Mismatch found." + ("" if args.fix else " Re-run with --fix to update."))
    return 1


if __name__ == "__main__":
    sys.exit(main())
