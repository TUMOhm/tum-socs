#!/usr/bin/env python3
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""
OSS license hygiene gate (docs/legal/CLEAN_ROOM_POLICY.md):
1. No Wazuh code or GPLv2-only material: Wazuh copyright lines, GPL-2.0-only license headers, Wazuh XML rules/decoders.
2. No Wazuh dependencies: NuGet/npm packages or container images named wazuh.
3. Sigma rules derived from SigmaHQ keep their Detection Rule License (DRL) 1.1 attribution: an author line and a DRL
   license line in the rule, and a DRL section in THIRD_PARTY_NOTICES.md.
Naming Wazuh to describe feature parity ("Wazuh-parity") is allowed: it describes behaviour, it copies nothing.
Usage: python scripts/license-hygiene.py [--self-test]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

# Files that must quote the banned markers to explain or test them.
EXEMPT = {"scripts/license-hygiene.py", "docs/legal/CLEAN_ROOM_POLICY.md"}

BANNED_TEXT = [
    (re.compile(r"copyright\s*(\(c\)|\u00a9)?[^\n]{0,60}\bwazuh\b", re.I), "Wazuh copyright notice"),
    (re.compile(r"\bwazuh,?\s+inc\b", re.I), "Wazuh, Inc. attribution"),
    (re.compile(r"SPDX-License-Identifier:\s*GPL-2\.0(-only)?(?![-+\w.])", re.I), "GPL-2.0-only SPDX header"),
    # [\s*#/]+ lets the phrase wrap across comment lines (" * ", "# ", "// ").
    (re.compile(r"GNU General Public[\s*#/]+License[\s*#/]*(?:\(version 2\)|,[\s*#/]*version 2|version 2)(?![\s*#/,]*(?:or|\.\d))", re.I), "GPLv2-only license header"),
]
# Grouped rules (<group><rule id=...>) and decoders, which Wazuh also writes standalone.
WAZUH_XML = re.compile(r"<group\s+name=\"[^\"]*\"\s*>.*?<rule\s+id=|<decoder\s+name=", re.I | re.S)
WAZUH_NAME = re.compile(r"wazuh", re.I)
# FROM may carry options (--platform=...) before the image.
IMAGE_LINE = re.compile(r"^\s*(?:image:|FROM)\s+(?:--\S+\s+)*([^\s-]\S*)", re.I | re.M)
PACKAGE_REF = re.compile(r"<PackageReference\s+Include=\"([^\"]+)\"", re.I)
SIGMAHQ_DERIVED = re.compile(r"github\.com/SigmaHQ|\bSigmaHQ\b|^license:[ \t]*[\"']?DRL", re.I | re.M)


def tracked_files(root: pathlib.Path) -> list[str]:
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
        return [p for p in out.decode("utf-8").split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        return [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]


def read_text(path: pathlib.Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:8192]:
        return None  # binary
    return data.decode("utf-8", errors="replace")


def yaml_value(text: str, key: str) -> str:
    """The scalar on a top-level `key:` line, unquoted; empty when absent or blank (a value on the next line is not one)."""
    m = re.search(rf"^{key}:[ \t]*([^\n#]*)", text, re.M)
    return m.group(1).strip().strip("'\"").strip() if m else ""


def check(root: pathlib.Path, files: list[str]) -> list[str]:
    errors: list[str] = []
    derived_rules = 0
    for rel in files:
        if rel in EXEMPT:
            continue
        text = read_text(root / rel)
        if text is None:
            continue
        name = rel.lower()

        for pattern, label in BANNED_TEXT:
            if m := pattern.search(text):
                line = text.count("\n", 0, m.start()) + 1
                errors.append(f"{rel}:{line}: {label} (clean-room policy bans Wazuh/GPLv2-only material)")

        if name.endswith(".xml") and WAZUH_XML.search(text):
            errors.append(f"{rel}: Wazuh-format XML rules/decoders (write clean-room Sigma/C# instead)")

        if name.endswith(".csproj"):
            errors += [f"{rel}: banned NuGet package {p}" for p in PACKAGE_REF.findall(text) if WAZUH_NAME.search(p)]

        if name.endswith("package.json"):
            try:
                manifest = json.loads(text)
            except json.JSONDecodeError:
                manifest = {}
            for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                errors += [f"{rel}: banned npm package {p}" for p in (manifest.get(section) or {}) if WAZUH_NAME.search(p)]

        if name.endswith((".yml", ".yaml")) or "dockerfile" in name.rsplit("/", 1)[-1]:
            errors += [f"{rel}: banned container image {img}" for img in IMAGE_LINE.findall(text) if WAZUH_NAME.search(img)]

        if name.startswith("rules/") and name.endswith((".yml", ".yaml")) and SIGMAHQ_DERIVED.search(text):
            derived_rules += 1
            if not yaml_value(text, "author"):
                errors.append(f"{rel}: SigmaHQ-derived rule without an author line (DRL 1.1 requires attribution)")
            if yaml_value(text, "license") != "DRL-1.1":
                errors.append(f"{rel}: SigmaHQ-derived rule without 'license: DRL-1.1'")
            if not re.search(r"^references:[ \t]*\r?\n(?:[ \t]*#.*\n)*[ \t]*-[ \t]*\S", text, re.M):   # YAML allows the list flush with the key
                errors.append(f"{rel}: SigmaHQ-derived rule without a source rule under 'references' (DRL 1.1)")

    if derived_rules:
        notices = read_text(root / "THIRD_PARTY_NOTICES.md") or ""
        if "Detection Rule License" not in notices:
            errors.append("THIRD_PARTY_NOTICES.md: SigmaHQ-derived rules present but no Detection Rule License (DRL) 1.1 section")
    return errors


def self_test() -> None:
    cases = {
        "src/Ok.cs": "/// Wazuh-parity FIM module, written from scratch.\n",
        "src/Copied.c": "/* Copyright (C) 2015, Wazuh Inc.\n * under the terms of the GNU General Public\n * License (version 2) as published by the FSF */\n",
        "src/Spdx.cs": "// SPDX-License-Identifier: GPL-2.0-only\n",
        "src/OrLater.cs": "// SPDX-License-Identifier: GPL-2.0-or-later\n",
        "ruleset/0010-rules.xml": "<group name=\"syslog,\">\n  <rule id=\"1002\" level=\"2\">\n",
        "ruleset/0020-decoders.xml": "<decoder name=\"custom\"><prematch>example</prematch></decoder>\n",
        "deploy/Dockerfile": "FROM --platform=linux/amd64 wazuh/wazuh-manager:4.9.0\nFROM mcr.microsoft.com/dotnet/aspnet:8.0\n",
        "rules/web/no-ref.yml": "title: n\nid: 3\nauthor: Example\nlicense: DRL-1.1\ndescription: from SigmaHQ\n",
        "rules/web/empty-author.yml": "title: e\nid: 4\nauthor:\nlicense: DRL-1.1\nreferences:\n  - https://github.com/SigmaHQ/sigma\n",
        "rules/web/bad-license.yml": "title: b\nid: 5\nauthor: Example\nlicense: DRL-invalid\nreferences:\n  - https://github.com/SigmaHQ/sigma\n",
        "rules/web/quoted-only.yml": "title: o\nid: 7\nlicense: \"DRL-1.1\"\n",
        "rules/web/flush-ref.yml": "title: f\nid: 8\nauthor: Example\nlicense: DRL-1.1\nreferences:\n- https://github.com/SigmaHQ/sigma/blob/master/rules/x.yml\n",
        "rules/web/quoted.yml":"title: q\nid: 6\nauthor: Example\nlicense: \"DRL-1.1\"\nreferences:\n  - https://github.com/SigmaHQ/sigma\n",
        "app/App.csproj": "<PackageReference Include=\"Wazuh.Client\" Version=\"1.0\" />\n<PackageReference Include=\"Npgsql\" Version=\"8\" />\n",
        "web/package.json": json.dumps({"dependencies": {"react": "19", "wazuh-api": "1"}}),
        "deploy/docker-compose.yml": "services:\n  m:\n    image: wazuh/wazuh-manager:4.9.0\n  c:\n    image: clickhouse/clickhouse-server:24.3\n",
        "rules/web/original.yml": "title: x\nid: 1\ndetection:\n  sel:\n    a: b\n",
        "rules/web/derived.yml": "title: y\nid: 2\nreferences:\n  - https://github.com/SigmaHQ/sigma/blob/master/rules/x.yml\n",
    }
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        for rel, body in cases.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(body, encoding="utf-8")
        errors = check(root, list(cases))
        joined = "\n".join(errors)
        for expected in ["src/Copied.c:1: Wazuh copyright", "src/Copied.c:2: GPLv2-only", "src/Spdx.cs:1: GPL-2.0-only",
                         "ruleset/0010-rules.xml: Wazuh-format", "banned NuGet package Wazuh.Client", "banned npm package wazuh-api",
                         "banned container image wazuh/wazuh-manager", "derived.yml: SigmaHQ-derived rule without an author",
                         "derived.yml: SigmaHQ-derived rule without 'license", "no Detection Rule License",
                         "0020-decoders.xml: Wazuh-format", "deploy/Dockerfile: banned container image wazuh/wazuh-manager",
                         "no-ref.yml: SigmaHQ-derived rule without a source rule", "empty-author.yml: SigmaHQ-derived rule without an author",
                         "bad-license.yml: SigmaHQ-derived rule without 'license",
                         "quoted-only.yml: SigmaHQ-derived rule without an author"]:
            assert expected in joined, f"self-test: missing '{expected}' in:\n{joined}"
        for clean in ["Ok.cs", "OrLater.cs", "original.yml", "Npgsql", "clickhouse", "quoted.yml", "dotnet/aspnet", "flush-ref.yml"]:
            assert clean not in joined, f"self-test: false positive on {clean}:\n{joined}"

        # A properly attributed derived rule passes once the notice has a DRL section.
        (root / "rules/web/derived.yml").write_text(cases["rules/web/derived.yml"] + "author: Florian Roth\nlicense: DRL-1.1\n", encoding="utf-8")
        (root / "THIRD_PARTY_NOTICES.md").write_text("## Detection Rule License (DRL) 1.1\n", encoding="utf-8")
        assert not [e for e in check(root, ["rules/web/derived.yml"]) if "derived" in e or "THIRD_PARTY" in e]
    print("license-hygiene self-test passed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    files = tracked_files(REPO_ROOT)
    errors = check(REPO_ROOT, files)
    for e in errors:
        print(f"::error::{e}" if "GITHUB_ACTIONS" in __import__("os").environ else e)
    print(f"License hygiene: {len(files)} tracked files checked, {len(errors)} violation(s).")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
