#!/usr/bin/env python3
"""
Documentation quality gate for TUM-SOCS (RFC-DOCS-001):
1. Validates UTF-8 encoding and rejects U+FFFD replacement chars, stray control chars (\r, \f, \b), and untranslated Thai prose in English-only governed Markdown files.
2. Uses a single CommonMark-compatible fence scanner (` ``` ` and `~~~`, matching char and length) to verify balanced fences and ignore code blocks during link checking.
3. Verifies inline Markdown links, reference-style Markdown links, and HTML <img src> relative paths resolve to existing files in the repository.
4. Validates YAML files (.coderabbit.yaml and .github/workflows/*.yml) with PyYAML enabled, YAML 1.2 bool scalar resolution, and duplicate mapping key rejection.
"""

from __future__ import annotations

import argparse
from html.parser import HTMLParser
import pathlib
import re
import sys
import tempfile
import urllib.parse

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

GOVERNED_LINK_FILES = [
    REPO_ROOT / "README.md",
    REPO_ROOT / "README-PLATFORMS.md",
    REPO_ROOT / "CONTRIBUTING.md",
    REPO_ROOT / "GIT_FLOW.md",
    REPO_ROOT / "SECURITY.md",
    REPO_ROOT / "AGENTS.md",
    REPO_ROOT / "docs" / "RFC-DOCS-001.md",
    REPO_ROOT / "docs" / "PROJECT_VISION.md",
    REPO_ROOT / "docs" / "FEATURES.md",
    REPO_ROOT / "docs" / "RFC_TUM_OPEN_SIEM.md",
    REPO_ROOT / "docs" / "AI_CODE_REVIEW_STRATEGY.md",
    REPO_ROOT / "docs" / "CENTRAL_DIRECTOR_CONSOLE_HANDOVER.md",
    REPO_ROOT / "docs" / "INSTALL.md",
    REPO_ROOT / "docs" / "INSTALL_AND_QUICKSTART_GUIDE.md",
    REPO_ROOT / ".github" / "copilot-instructions.md",
]

for sub in ("architecture", "development", "security", "features", "ai", "legal"):
    subdir = REPO_ROOT / "docs" / sub
    if subdir.exists():
        GOVERNED_LINK_FILES.extend(sorted(subdir.rglob("*.md")))

INLINE_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
REF_DEF_RE = re.compile(r"^ {0,3}\[(?!\^)([^\]]+)\]:\s*(<[^>\r\n]+>|\S+)")
FULL_OR_COLLAPSED_REF_RE = re.compile(r"\[([^\]]*)\]\[([^\]]*)\]")
SHORTCUT_REF_RE = re.compile(r"(?<![\\!])\[([^\[\]]+)\](?![\(\[:])")
SHORTCUT_IMG_REF_RE = re.compile(r"!\[([^\[\]]+)\](?![\(\[:])")
OPEN_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
CLOSE_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")
STRAY_CR_RE = re.compile(r"\r(?!\n)")
THAI_CHAR_RE = re.compile(r"[\u0E00-\u0E7F]")


def scan_outside_fences(
    text: str,
    rel_label: str,
    errors: list[str],
) -> list[tuple[int, str]]:
    """
    Single CommonMark-compatible fence scanner:
    - Records fence char (` or ~) and run length on opening (ignoring backtick lines whose info string contains backticks).
    - Closes only on same char with run length >= opening length and whitespace-only trailing suffix.
    - Reports an error if EOF is reached while still inside a fence.
    - Returns (1-based line_no, line_text) pairs outside fenced blocks.
    """
    outside: list[tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    open_line = 0

    for line_no, line in enumerate(text.splitlines(), start=1):
        if not in_fence:
            open_match = OPEN_FENCE_RE.match(line)
            if open_match:
                marker, info = open_match.group(1), line[open_match.end():]
                if marker[0] == "`" and "`" in info:
                    outside.append((line_no, line))
                    continue
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                open_line = line_no
                continue
            outside.append((line_no, line))
        else:
            close_match = CLOSE_FENCE_RE.match(line)
            if close_match:
                marker = close_match.group(1)
                if marker[0] == fence_char and len(marker) >= fence_len:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                    open_line = 0

    if in_fence:
        errors.append(f"{rel_label}:{open_line}: unclosed '{fence_char * fence_len}' fenced code block")

    return outside


def check_markdown_text(
    text: str,
    rel_label: str,
    errors: list[str],
) -> list[tuple[int, str]]:
    if "\ufffd" in text:
        errors.append(f"{rel_label}: contains Unicode replacement character U+FFFD (possible mojibake)")

    if STRAY_CR_RE.search(text):
        errors.append(f"{rel_label}: contains stray carriage return character \\r outside CRLF line endings")

    for ctrl_name, ctrl_char in (("\\f", "\f"), ("\\b", "\b")):
        if ctrl_char in text:
            errors.append(f"{rel_label}: contains stray control character {ctrl_name}")

    thai_match = THAI_CHAR_RE.search(text)
    if thai_match:
        line_no = text[: thai_match.start()].count("\n") + 1
        errors.append(f"{rel_label}:{line_no}: contains non-English Thai text in English-only governed documentation")

    return scan_outside_fences(text, rel_label, errors)


class _ImgSrcParser(HTMLParser):
    def __init__(self, start_line: int) -> None:
        super().__init__(convert_charrefs=True)
        self.start_line = start_line
        self.results: list[tuple[int, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "img":
            return
        line_no = self.start_line + self.getpos()[0] - 1
        for attr_name, attr_val in attrs:
            if attr_name.lower() == "src" and attr_val is not None:
                self.results.append((line_no, attr_val))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


_COMMONMARK_HTML_TAG_RE = re.compile(
    r"<!--[\s\S]*?-->"
    r"|</[A-Za-z][A-Za-z0-9-]*[ \t\r\n]*>"
    r"|<[A-Za-z][A-Za-z0-9-]*"
    r"(?:[ \t\r\n]+[A-Za-z_:][A-Za-z0-9_.:-]*"
    r"(?:[ \t\r\n]*=[ \t\r\n]*(?:\"[^\"]*\"|'[^']*'|[^ \t\r\n\"'=<>`]+))?)*"
    r"[ \t\r\n]*/?>"
)


def _find_html_tag_end(text: str, start: int) -> int:
    """Return exclusive end index of a CommonMark-valid HTML tag or comment starting at `start`, or -1."""
    match = _COMMONMARK_HTML_TAG_RE.match(text, start)
    return match.end() if match else -1


def _strip_inline_code_in_block(block: str) -> str:
    """Blank out CommonMark inline code spans within a single non-blank paragraph block."""
    out: list[str] = []
    i = 0
    n = len(block)
    while i < n:
        ch = block[i]
        if ch == "\\" and i + 1 < n:
            out.append(block[i : i + 2])
            i += 2
            continue

        if ch == "<":
            tag_end = _find_html_tag_end(block, i)
            if tag_end != -1:
                out.append(block[i:tag_end])
                i = tag_end
                continue

        if ch != "`":
            out.append(ch)
            i += 1
            continue

        tick_start = i
        while i < n and block[i] == "`":
            i += 1
        tick_len = i - tick_start
        search_pos = i
        matched_end = -1
        while search_pos < n:
            idx = block.find("`", search_pos)
            if idx == -1:
                break
            run_end = idx
            while run_end < n and block[run_end] == "`":
                run_end += 1
            if run_end - idx == tick_len:
                matched_end = run_end
                break
            search_pos = run_end

        if matched_end != -1:
            span = block[tick_start:matched_end]
            out.append("".join("\n" if c == "\n" else " " for c in span))
            i = matched_end
        else:
            out.append(block[tick_start:i])
    return "".join(out)


def strip_inline_code_spans(text: str) -> str:
    """Blank out CommonMark inline backtick code spans per paragraph block, preserving line numbers."""
    parts = re.split(r"(\n[ \t]*\n)", text)
    return "".join(
        part if idx % 2 == 1 else _strip_inline_code_in_block(part)
        for idx, part in enumerate(parts)
    )


def extract_img_srcs(html_block: str, start_line: int) -> list[tuple[int, str]]:
    stripped = strip_inline_code_spans(html_block)
    results: list[tuple[int, str]] = []
    for match in _COMMONMARK_HTML_TAG_RE.finditer(stripped):
        tag_text = match.group(0)
        if not tag_text[:4].lower().startswith("<img"):
            continue
        if len(tag_text) > 4 and tag_text[4] not in (" ", "\t", "\r", "\n", "/", ">"):
            continue
        tag_line = start_line + stripped[: match.start()].count("\n")
        parser = _ImgSrcParser(tag_line)
        parser.feed(tag_text)
        parser.close()
        results.extend(parser.results)
    return results


def validate_link_target(
    base_dir: pathlib.Path,
    repo_root: pathlib.Path,
    rel_label: str,
    line_no: int,
    raw_target: str,
    errors: list[str],
    *,
    is_html_attr: bool = False,
) -> None:
    target = raw_target.strip()
    if not target:
        return
    if not is_html_attr:
        if target.startswith("<") and ">" in target:
            target = target[1 : target.index(">")]
        elif " " in target:
            target = target.split(" ", 1)[0]

    if not target or target.startswith(("http://", "https://", "mailto:", "#")):
        return

    parsed = urllib.parse.urlparse(target)
    rel_path = urllib.parse.unquote(parsed.path)
    if not rel_path:
        return

    resolved = (
        (repo_root / rel_path.lstrip("/")).resolve()
        if rel_path.startswith("/")
        else (base_dir / rel_path).resolve()
    )
    if not resolved.exists():
        errors.append(f"{rel_label}:{line_no}: broken relative link '{target}'")


def check_links(
    path: pathlib.Path,
    outside_lines: list[tuple[int, str]],
    rel_label: str,
    errors: list[str],
    *,
    repo_root: pathlib.Path = REPO_ROOT,
) -> None:
    ref_defs: dict[str, tuple[int, str]] = {}
    used_refs: list[tuple[int, str]] = []
    contiguous_blocks: list[list[tuple[int, str]]] = []

    for line_no, line in outside_lines:
        if contiguous_blocks and contiguous_blocks[-1][-1][0] + 1 == line_no:
            contiguous_blocks[-1].append((line_no, line))
        else:
            contiguous_blocks.append([(line_no, line)])

        ref_def = REF_DEF_RE.match(line)
        if ref_def:
            ref_id = " ".join(ref_def.group(1).split()).lower()
            ref_defs.setdefault(ref_id, (line_no, ref_def.group(2)))
            continue

        for match in INLINE_LINK_RE.finditer(line):
            validate_link_target(path.parent, repo_root, rel_label, line_no, match.group(1), errors)

        for match in FULL_OR_COLLAPSED_REF_RE.finditer(line):
            text_part = match.group(1)
            ref_part = match.group(2) if match.group(2) else text_part
            ref_id = " ".join(ref_part.split()).lower()
            if ref_id:
                used_refs.append((line_no, ref_id))

        for pattern in (SHORTCUT_REF_RE, SHORTCUT_IMG_REF_RE):
            for match in pattern.finditer(line):
                ref_id = " ".join(match.group(1).split()).lower()
                if ref_id:
                    used_refs.append((line_no, ref_id))

    for block in contiguous_blocks:
        start_line = block[0][0]
        joined = "\n".join(text for _, text in block)
        for match_line, src_val in extract_img_srcs(joined, start_line):
            validate_link_target(
                path.parent,
                repo_root,
                rel_label,
                match_line,
                src_val,
                errors,
                is_html_attr=True,
            )

    validated_ref_defs: set[str] = set()
    for _use_line, ref_id in used_refs:
        if ref_id in ref_defs and ref_id not in validated_ref_defs:
            validated_ref_defs.add(ref_id)
            def_line, def_target = ref_defs[ref_id]
            validate_link_target(path.parent, repo_root, rel_label, def_line, def_target, errors)


def load_yaml_strict(yaml_text: str):
    import yaml  # type: ignore

    class Yaml12NoDupSafeLoader(yaml.SafeLoader):
        yaml_implicit_resolvers = {
            key: [(tag, pat) for tag, pat in entries if tag != "tag:yaml.org,2002:bool"]
            for key, entries in yaml.SafeLoader.yaml_implicit_resolvers.items()
        }

    # Align bool scalar resolution with YAML 1.2 (GitHub Actions workflow behavior) so ON/YES/OFF/NO remain strings.
    Yaml12NoDupSafeLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool",
        re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
        list("tTfF"),
    )

    def construct_mapping_no_duplicates(loader, node, deep=False):
        mapping: dict = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            try:
                if key in mapping:
                    raise yaml.constructor.ConstructorError(
                        "while constructing a mapping",
                        node.start_mark,
                        f"found duplicate key {key!r}",
                        key_node.start_mark,
                    )
            except TypeError:
                pass
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    Yaml12NoDupSafeLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        construct_mapping_no_duplicates,
    )
    return yaml.load(yaml_text, Loader=Yaml12NoDupSafeLoader)


def check_yaml_files(errors: list[str]) -> None:
    try:
        import yaml  # type: ignore  # noqa: F401
    except ImportError as exc:
        errors.append(
            f"PyYAML is required to validate YAML files (.coderabbit.yaml, .github/workflows/*.yml): {exc}"
        )
        return

    yaml_targets = [REPO_ROOT / ".coderabbit.yaml"]
    wf_dir = REPO_ROOT / ".github" / "workflows"
    if wf_dir.exists():
        yaml_targets.extend(sorted(wf_dir.glob("*.yml")))
        yaml_targets.extend(sorted(wf_dir.glob("*.yaml")))

    for ypath in yaml_targets:
        if not ypath.exists():
            continue
        try:
            load_yaml_strict(ypath.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{ypath.relative_to(REPO_ROOT)}: invalid YAML ({exc})")


FEATURE_STATUSES = {"IMPLEMENTED", "PARTIAL", "IN_PROGRESS", "PLANNED", "DEPRECATED"}
VERIFICATION_LEVELS = {"Unit/Mock", "In-Process API", "Real Container", "UI/Electron", "Partial/No Live Proof"}
UNBUILT_STATUSES = {"PLANNED", "IN_PROGRESS", "DEPRECATED"}
TEST_FILE_RE = re.compile(r"`((?:tests/(?:[\w.-]+/)*)?[A-Za-z0-9_][\w.-]*Tests\.cs)`")


def check_feature_matrix(text: str, label: str, errors: list[str], tests_root: pathlib.Path) -> None:
    """Every feature row declares a valid Status and Verification level, and the test files it cites exist."""
    header: list[str] | None = None
    test_names = {p.name for p in tests_root.rglob("*Tests.cs")} if tests_root.exists() else set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.startswith("|"):
            header = None if not line.strip() else header
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if "Feature" in cells and "Status" in cells:
            header = cells
            if "Verification" not in cells:
                errors.append(f"{label}:{lineno}: feature table has no Verification column")
            continue
        if header is None or set("".join(cells)) <= set(":- "):
            continue
        row = dict(zip(header, cells))
        status = row.get("Status", "").strip("`")
        level = row.get("Verification", "").strip("`")
        feature = row.get("Feature", "?")
        if status not in FEATURE_STATUSES:
            errors.append(f"{label}:{lineno}: {feature}: invalid Status '{status}'")
        if level == "—":
            if status not in UNBUILT_STATUSES:
                errors.append(f"{label}:{lineno}: {feature}: {status} rows need a Verification level, not '—'")
        elif level not in VERIFICATION_LEVELS:
            errors.append(f"{label}:{lineno}: {feature}: invalid Verification '{level}'")
        for ref in TEST_FILE_RE.findall(row.get("Code Evidence", "")):
            exists = (tests_root.parent / ref).exists() if ref.startswith("tests/") else ref in test_names
            if not exists:
                errors.append(f"{label}:{lineno}: {feature}: referenced test file '{ref}' does not exist")


def run_self_tests() -> int:
    failures: list[str] = []

    def expect_ok(label: str, text: str, base_dir: pathlib.Path, root_dir: pathlib.Path | None = None) -> None:
        errs: list[str] = []
        outside = check_markdown_text(text, label, errs)
        check_links(base_dir / "doc.md", outside, label, errs, repo_root=root_dir or base_dir)
        if errs:
            failures.append(f"Expected PASS for '{label}', got: {errs}")

    def expect_fail(label: str, text: str, base_dir: pathlib.Path, substr: str, root_dir: pathlib.Path | None = None) -> None:
        errs: list[str] = []
        outside = check_markdown_text(text, label, errs)
        check_links(base_dir / "doc.md", outside, label, errs, repo_root=root_dir or base_dir)
        if not any(substr in e for e in errs):
            failures.append(f"Expected FAIL containing '{substr}' for '{label}', got: {errs}")

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / "exists.md").write_text("# Target\n", encoding="utf-8")
        (root / "pic.png").write_bytes(b"PNG")
        (root / "guide with spaces.md").write_text("# Spaced Target\n", encoding="utf-8")

        # Fence scanner controls
        expect_ok(
            "nested-4-backticks",
            "````markdown\n```text\n[broken](missing.md)\n```\n````\n[ok](exists.md)\n",
            root,
        )
        expect_fail(
            "unclosed-tilde-fence",
            "~~~mermaid\nflowchart LR\nA --> B\n",
            root,
            "unclosed '~~~' fenced code block",
        )

        # Carriage return, control char, and English-only controls
        expect_ok("valid-crlf", "Line 1\r\nLine 2\r\n", root)
        expect_fail("stray-cr", "left\rright\n", root, "stray carriage return")
        expect_fail("stray-ff", "left\fright\n", root, "stray control character \\f")
        expect_fail("thai-text", "English line\nภาษาไทย\n", root, "English-only governed documentation")

        # Reference-style and HTML img link controls (spaces, data-src vs src, repo-root, multiline)
        (root / "pic with spaces.png").write_bytes(b"PNG")
        (root / "root-hero.png").write_bytes(b"PNG")
        (root / "sub").mkdir()
        expect_ok("valid-ref-link", "See [guide][ref].\n\n[ref]: exists.md\n", root)
        expect_ok("valid-angle-ref-link", "See [guide][ref].\n\n[ref]: <guide with spaces.md>\n", root)
        expect_ok("valid-html-img", '<img src="pic.png" alt="ok" />\n', root)
        expect_ok("valid-spaced-html-img", '<img src="pic with spaces.png" alt="ok" />\n', root)
        expect_ok("valid-root-html-img", '<img src="/root-hero.png" alt="ok" />\n', root / "sub", root)
        expect_fail("broken-ref-link", "See [guide][ref].\n\n[ref]: missing.md\n", root, "missing.md")
        expect_fail("broken-html-img", '<img src="missing.png" alt="bad" />\n', root, "missing.png")
        expect_fail(
            "broken-data-src-html-img",
            '<img data-src="pic.png" src="missing-real-src.png" />\n',
            root,
            "missing-real-src.png",
        )
        expect_fail(
            "broken-multiline-html-img",
            '<img\n  alt="multiline"\n  src="missing-multiline.png" />\n',
            root,
            "missing-multiline.png",
        )
        expect_fail(
            "inline-script-then-broken-img",
            'Use `<script>` here.\n<img src="missing-after-script.png" />\n',
            root,
            "missing-after-script.png",
        )
        expect_fail(
            "escaped-backticks-around-broken-img",
            'Escaped \\` <img src="missing-escaped.png" /> \\`\n',
            root,
            "missing-escaped.png",
        )
        expect_fail(
            "unclosed-backtick-across-blank-line",
            'Literal `\n\n<img src="missing-across-blocks.png" />\n\nAnother `\n',
            root,
            "missing-across-blocks.png",
        )
        expect_fail(
            "backticks-inside-html-img-attrs",
            '<img alt="`left`" src="missing-in-backtick-attrs.png" title="`right`" />\n',
            root,
            "missing-in-backtick-attrs.png",
        )
        expect_fail(
            "pseudo-tag-with-backtick",
            'Text <x`>y` <img src="missing-pseudo-tag.png" /> `z`\n',
            root,
            "missing-pseudo-tag.png",
        )

        # YAML duplicate-key & YAML 1.2 GitHub-compatible passing controls
        try:
            loaded = load_yaml_strict("on: [push]\nenv:\n  ON: \"a\"\n  YES: \"b\"\nreviews:\n  profile: chill\n")
            if loaded != {"on": ["push"], "env": {"ON": "a", "YES": "b"}, "reviews": {"profile": "chill"}}:
                failures.append(f"Unexpected YAML load result: {loaded}")
        except Exception as exc:
            failures.append(f"Expected valid YAML 1.2 control to pass, raised: {exc}")

        try:
            load_yaml_strict("reviews: {}\nreviews: {}\n")
            failures.append("Expected duplicate YAML mapping key control to fail, but it succeeded")
        except Exception:
            pass

    # Feature matrix controls
    with tempfile.TemporaryDirectory() as tmp:
        troot = pathlib.Path(tmp) / "tests"
        (troot / "Suite").mkdir(parents=True)
        (troot / "Suite" / "RealTests.cs").write_text("// test", encoding="utf-8")
        head = "| Feature | Status | Verification | Code Evidence | Notes |\n| :--- | :--- | :--- | :--- | :--- |\n"

        def matrix(row: str) -> list[str]:
            errs: list[str] = []
            check_feature_matrix(head + row + "\n", "matrix", errs, troot)
            return errs

        if matrix("| **A** | `IMPLEMENTED` | `Unit/Mock` | `RealTests.cs` | ok |"):
            failures.append("Expected a valid feature row to pass")
        if not matrix("| **A** | `IMPLEMENTED` | `Mostly Works` | `RealTests.cs` | x |"):
            failures.append("Expected an invalid Verification level to fail")
        if not matrix("| **A** | `IMPLEMENTED` | — | `RealTests.cs` | x |"):
            failures.append("Expected an IMPLEMENTED row without a Verification level to fail")
        if matrix("| **A** | `PLANNED` | — | — | x |"):
            failures.append("Expected a PLANNED row with '—' to pass")
        if not matrix("| **A** | `DONE` | `Unit/Mock` | — | x |"):
            failures.append("Expected an invalid Status to fail")
        if not matrix("| **A** | `IMPLEMENTED` | `Unit/Mock` | `GhostTests.cs` | x |"):
            failures.append("Expected a missing referenced test file to fail")
        if not matrix("| **A** | `IMPLEMENTED` | `Unit/Mock` | `tests/Agent.UnitTests.cs` | x |"):
            failures.append("Expected a missing dotted test file name directly under tests/ to fail")
        if not matrix("| **A** | `IMPLEMENTED` | `Unit/Mock` | `tests/GhostTests.cs` | x |"):
            failures.append("Expected a missing test file directly under tests/ to fail")
        if matrix("| **A** | `IMPLEMENTED` | `Unit/Mock` | `tests/Suite/RealTests.cs` | ok |"):
            failures.append("Expected a full tests/ path that exists to pass")
        errs: list[str] = []
        check_feature_matrix("| Feature | Status | Code Evidence |\n| :--- | :--- | :--- |\n", "nocol", errs, troot)
        if not errs:
            failures.append("Expected a feature table without a Verification column to fail")

    if failures:
        print("Self-tests failed:")
        for item in failures:
            print(f" - {item}")
        return 1

    print("Documentation validator self-tests passed.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate governed Markdown docs and CI YAML files.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in validator regression controls.")
    args = parser.parse_args()

    if args.self_test:
        return run_self_tests()

    errors: list[str] = []
    seen: set[pathlib.Path] = set()
    for path in GOVERNED_LINK_FILES:
        rel_label = str(path.relative_to(REPO_ROOT))
        if path in seen or not path.exists():
            if not path.exists():
                errors.append(f"Missing governed file: {rel_label}")
            continue
        seen.add(path)
        try:
            text = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{rel_label}: invalid UTF-8 ({exc})")
            continue

        outside = check_markdown_text(text, rel_label, errors)
        check_links(path, outside, rel_label, errors)

    check_yaml_files(errors)

    features = REPO_ROOT / "docs" / "FEATURES.md"
    if features.exists():
        check_feature_matrix(features.read_text(encoding="utf-8"), "docs/FEATURES.md", errors, REPO_ROOT / "tests")

    if errors:
        print("Documentation validation failed:")
        for err in errors:
            print(f" - {err}")
        return 1

    print(f"Documentation validation passed ({len(seen)} governed Markdown files checked).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
