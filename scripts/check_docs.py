#!/usr/bin/env python3
"""Repository documentation gate for fsqlite.

Verifies that maintained Markdown documents:
1. Contain no machine-local paths (`file://`, `/Users/...`, `/home/...`).
2. Resolve every relative Markdown link inside the repository to an existing path.
3. End with the required `common-doc-guidelines.md` footer (excluding generated agent files).
4. Contain no em dashes or en dashes outside tbd-managed blocks (keeping prose mechanical-tell free).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote

REPO_DIR = Path(__file__).resolve().parent.parent
REAL_REPO_DIR = REPO_DIR.resolve()

SKIP_DIRS = {
    ".git",
    ".tbd",
    ".venv",
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
}

GENERATED_MARKDOWN = {
    ".agents/skills/tbd/SKILL.md",
    ".claude/skills/tbd/SKILL.md",
}

AGENT_PROMPT_PREFIXES = (
    ".claude/agents/",
    ".codex/agents/",
)

FOOTER_MARKER = "This document follows common-doc-guidelines.md."
MACHINE_PATH_RE = re.compile(r"file://|/(?:Users|home)/[\w.-]+/", re.IGNORECASE)
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*:", re.IGNORECASE)
TBD_BLOCK_RE = re.compile(
    r"<!-- BEGIN TBD INTEGRATION\b.*?<!-- END TBD INTEGRATION -->",
    re.DOTALL,
)
DASH_RE = re.compile(r"[\u2013\u2014]")
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
INLINE_CODE_RE = re.compile(r"`+[^`\n]*`+")


def iter_markdown_files() -> list[Path]:
    results: list[Path] = []
    for path in sorted(REPO_DIR.rglob("*.md")):
        rel = path.relative_to(REPO_DIR)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        results.append(path)
    return results


def strip_markdown_code(source: str) -> str:
    fence: str | None = None
    prose_lines: list[str] = []
    for line in source.splitlines():
        match = FENCE_RE.match(line)
        marker = match.group(1) if match else None
        if fence is None and marker is not None:
            fence = marker
            continue
        if (
            fence is not None
            and marker is not None
            and marker[0] == fence[0]
            and len(marker) >= len(fence)
        ):
            fence = None
            continue
        if fence is None:
            prose_lines.append(line)
    return INLINE_CODE_RE.sub("", "\n".join(prose_lines))


def is_inside_repo(path: Path) -> bool:
    try:
        path.relative_to(REAL_REPO_DIR)
        return True
    except ValueError:
        return False


def check_file(path: Path) -> list[str]:
    errors: list[str] = []
    rel_posix = path.relative_to(REPO_DIR).as_posix()
    source = path.read_text(encoding="utf-8")

    if MACHINE_PATH_RE.search(source):
        errors.append(f"{rel_posix}: contains a machine-local path")

    if rel_posix not in GENERATED_MARKDOWN:
        unmanaged = TBD_BLOCK_RE.sub("", source)
        if DASH_RE.search(unmanaged):
            errors.append(f"{rel_posix}: maintained prose contains an em dash or en dash")
        is_agent_prompt = any(rel_posix.startswith(prefix) for prefix in AGENT_PROMPT_PREFIXES)
        if not is_agent_prompt and not rel_posix.endswith(".tryscript.md"):
            if FOOTER_MARKER not in source:
                errors.append(f"{rel_posix}: missing required common-doc-guidelines.md footer")

    prose = strip_markdown_code(source)
    for match in LINK_RE.finditer(prose):
        target = match.group(1).strip()
        if not target or target.startswith("#"):
            continue
        if target.startswith("<") and target.endswith(">"):
            target = target[1:-1]
        if SCHEME_RE.match(target):
            continue
        rel_target = target.split("#", 1)[0].split("?", 1)[0]
        if not rel_target:
            continue
        if rel_target.startswith("/"):
            errors.append(f"{rel_posix}: link uses an absolute local path: {target}")
            continue
        resolved = (path.parent / unquote(rel_target)).resolve()
        if not is_inside_repo(resolved):
            errors.append(f"{rel_posix}: link escapes repository: {target}")
            continue
        if not resolved.exists():
            errors.append(f"{rel_posix}: broken local link: {target}")
            continue

    return errors


def main() -> int:
    files = iter_markdown_files()
    all_errors: list[str] = []
    for path in files:
        all_errors.extend(check_file(path))
    if all_errors:
        for err in all_errors:
            print(f"error: {err}", file=sys.stderr)
        return 1
    print(f"docs: editorial rules, footers, and local links hold in {len(files)} Markdown files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
