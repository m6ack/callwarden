#!/usr/bin/env python3
"""Enforce English/Chinese documentation parity for user-facing docs (NR-DOC-01).

Scope: ``README.md`` and every Markdown document under ``docs/`` except the
explicit governance / architecture exemptions below. Every in-scope English
document must have a paired ``.zh-CN.md`` sibling, every ``.zh-CN.md`` must
have its English original (orphans fail), and both files of each pair must be
non-empty with a complete heading hierarchy (one H1, no skipped levels).

Zero third-party dependencies (Python 3.9+ standard library only).
"""

from __future__ import annotations

import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

# Governance, standards and frozen-architecture files kept English-only (or,
# for REQUIREMENTS-zh.md, intentionally Chinese-only by baseline convention).
EXEMPT_PATHS = {
    "AGENTS.md",
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "NOTICE",
    "SECURITY.md",
    "docs/ARCHITECTURE.md",
    "docs/DESIGN-CONFIRM-MCP.md",
    "docs/SCHEMA-v1.md",
    "docs/REQUIREMENTS-zh.md",
}
EXEMPT_DIR_PREFIXES = ("docs/adr/",)
ZH_SUFFIX = ".zh-CN.md"


def is_in_scope(rel: pathlib.Path) -> bool:
    posix = rel.as_posix()
    if not posix.endswith(".md"):
        return False
    if posix in EXEMPT_PATHS:
        return False
    if any(posix.startswith(prefix) for prefix in EXEMPT_DIR_PREFIXES):
        return False
    if posix == "README.md" or posix.startswith("docs/"):
        return True
    return False


def collect_docs() -> list[pathlib.Path]:
    docs: list[pathlib.Path] = []
    readme = REPO_ROOT / "README.md"
    if readme.is_file():
        docs.append(pathlib.Path("README.md"))
    docs_dir = REPO_ROOT / "docs"
    if docs_dir.is_dir():
        for path in sorted(docs_dir.rglob("*.md")):
            rel = path.relative_to(REPO_ROOT)
            if is_in_scope(rel):
                docs.append(rel)
    return sorted(docs)


def check_headings(path: pathlib.Path) -> list[str]:
    """Return heading-structure errors; [] means complete."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"{path}: unreadable ({exc})"]
    if not text.strip():
        return [f"{path}: file is empty"]
    errors: list[str] = []
    levels: list[tuple[int, int]] = []
    in_fence = False
    fence_marker = ""
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            marker = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif marker == fence_marker:
                in_fence = False
            continue
        if in_fence:
            continue
        if line.startswith("#"):
            hashes = len(line) - len(line.lstrip("#"))
            if 1 <= hashes <= 6 and len(line) > hashes and line[hashes] == " ":
                levels.append((hashes, lineno))
    if not levels:
        return [f"{path}: no Markdown headings found"]
    if levels[0][0] != 1:
        errors.append(f"{path}:{levels[0][1]}: document must start with an H1 title")
    h1_count = sum(1 for level, _ in levels if level == 1)
    if h1_count != 1:
        errors.append(f"{path}: expected exactly one H1 title, found {h1_count}")
    for (prev, prev_line), (cur, cur_line) in zip(levels, levels[1:]):
        if cur > prev + 1:
            errors.append(
                f"{path}:{cur_line}: heading level jumps from H{prev} (line {prev_line}) to H{cur}"
            )
    return errors


def main() -> int:
    errors: list[str] = []
    pairs: list[tuple[str, str]] = []
    seen_zh: set[pathlib.Path] = set()
    for rel in collect_docs():
        if rel.name.endswith(ZH_SUFFIX):
            base_name = rel.name[: -len(ZH_SUFFIX)] + ".md"
            base = rel.with_name(base_name)
            seen_zh.add(rel)
            if not (REPO_ROOT / base).is_file():
                errors.append(f"{rel.as_posix()}: orphan Chinese doc (missing {base.as_posix()})")
            continue
        zh_rel = rel.with_name(rel.name[: -len(".md")] + ZH_SUFFIX)
        if not (REPO_ROOT / zh_rel).is_file():
            errors.append(
                f"{rel.as_posix()}: missing paired translation {zh_rel.as_posix()}"
            )
            continue
        pairs.append((rel.as_posix(), zh_rel.as_posix()))
        errors.extend(check_headings(REPO_ROOT / rel))
        errors.extend(check_headings(REPO_ROOT / zh_rel))

    if errors:
        print("Documentation parity check FAILED:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"Documentation parity OK: {len(pairs)} EN/ZH pairs validated")
    for en, zh in pairs:
        print(f"  - {en} <-> {zh}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
