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
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "node_modules",
    "target",
    "dist",
    "dist-test",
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


def iter_markdown_files(repo_dir: Path | None = None) -> list[Path]:
    root = REPO_DIR if repo_dir is None else repo_dir
    results: list[Path] = []
    for path in sorted(root.rglob("*.md")):
        rel = path.relative_to(root)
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


def extract_trailing_html_comment(source: str) -> str | None:
    stripped = source.rstrip()
    if not stripped.endswith("-->"):
        return None
    open_idx = stripped.rfind("<!--")
    if open_idx == -1:
        return None
    body = stripped[open_idx + 4 : -3]
    if "-->" in body:
        return None
    return body


def is_inside_repo(path: Path, real_repo_dir: Path | None = None) -> bool:
    root = REAL_REPO_DIR if real_repo_dir is None else real_repo_dir
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def check_file(path: Path, repo_dir: Path | None = None) -> list[str]:
    root = REPO_DIR if repo_dir is None else repo_dir
    real_root = REAL_REPO_DIR if repo_dir is None else root.resolve()
    errors: list[str] = []
    rel_posix = path.relative_to(root).as_posix()
    source = path.read_text(encoding="utf-8")

    if MACHINE_PATH_RE.search(source):
        errors.append(f"{rel_posix}: contains a machine-local path")

    prose = strip_markdown_code(source)
    footer_count = prose.count(FOOTER_MARKER)
    if footer_count > 1:
        errors.append(
            f"{rel_posix}: contains multiple common-doc-guidelines.md footers ({footer_count})"
        )

    if rel_posix not in GENERATED_MARKDOWN:
        unmanaged = TBD_BLOCK_RE.sub("", source)
        if DASH_RE.search(unmanaged):
            errors.append(f"{rel_posix}: maintained prose contains an em dash or en dash")
        is_agent_prompt = any(rel_posix.startswith(prefix) for prefix in AGENT_PROMPT_PREFIXES)
        if not is_agent_prompt and not rel_posix.endswith(".tryscript.md"):
            trailing_comment = extract_trailing_html_comment(source)
            trailing_prose_comment = extract_trailing_html_comment(prose)
            has_trailing_footer = (
                trailing_comment is not None
                and FOOTER_MARKER in trailing_comment
                and trailing_prose_comment is not None
                and FOOTER_MARKER in trailing_prose_comment
            )
            if footer_count == 0:
                errors.append(f"{rel_posix}: missing required common-doc-guidelines.md footer")
            elif not has_trailing_footer:
                errors.append(
                    f"{rel_posix}: common-doc-guidelines.md footer must appear in a trailing HTML comment at the end of the file"
                )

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
        if not is_inside_repo(resolved, real_root):
            errors.append(f"{rel_posix}: link escapes repository: {target}")
            continue
        if not resolved.exists():
            errors.append(f"{rel_posix}: broken local link: {target}")
            continue

    return errors


def main(repo_dir: Path | None = None) -> int:
    files = iter_markdown_files(repo_dir)
    if not files:
        print("error: no Markdown files found to check", file=sys.stderr)
        return 1
    all_errors: list[str] = []
    for path in files:
        all_errors.extend(check_file(path, repo_dir))
    if all_errors:
        for err in all_errors:
            print(f"error: {err}", file=sys.stderr)
        return 1
    print(f"docs: editorial rules, footers, and local links hold in {len(files)} Markdown files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
