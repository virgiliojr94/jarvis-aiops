"""Section-aware Markdown knowledge indexer (## / ###) with secret scrubbing."""

from __future__ import annotations

import hashlib
import logging
import re
from pathlib import Path
from typing import Optional

from enrichment import strip_secrets
import memory

logger = logging.getLogger(__name__)


def _infer_category(rel_path: str) -> str:
    low = rel_path.lower()
    if "postmortem" in low or "post-mortem" in low or "rca" in low:
        return "postmortem"
    if "runbook" in low or "playbook" in low:
        return "runbook"
    if "wiki" in low or "guide" in low or "sop" in low:
        return "wiki"
    if "arch" in low or "topology" in low:
        return "architecture"
    return "general"


def _extract_doc_title(text: str, fallback: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("# ") and not s.startswith("## "):
            return s[2:].strip()
    return fallback.replace(".md", "").replace("-", " ").replace("_", " ").strip()


def parse_markdown_to_chunks(
    filepath: str | Path,
    root_dir: Optional[str | Path] = None,
    max_chunk_chars: int = 1800,
    min_chunk_chars: int = 40,
) -> list[dict]:
    """Split a Markdown document into semantic chunks along ## and ### headings."""
    p = Path(filepath).resolve()
    if not p.is_file():
        return []
    try:
        raw = p.read_text(encoding="utf-8")
    except Exception as exc:
        logger.warning("Failed reading markdown %s: %s", p, exc)
        return []

    rel = p.relative_to(Path(root_dir).resolve()).as_posix() if root_dir else p.name
    doc_title = _extract_doc_title(raw, p.name)
    category = _infer_category(rel)

    sections: list[tuple[str, list[str]]] = []
    current_heading = doc_title
    current_lines: list[str] = []

    for line in raw.splitlines():
        m = re.match(r"^(#{2,3})\s+(.+)$", line.strip())
        if m:
            if current_lines:
                sections.append((current_heading, current_lines))
            current_heading = m.group(2).strip()
            current_lines = [line]
        else:
            current_lines.append(line)

    if current_lines:
        sections.append((current_heading, current_lines))

    chunks: list[dict] = []
    for idx, (sec_title, lines) in enumerate(sections):
        body = strip_secrets("\n".join(lines).strip())
        if len(body) < min_chunk_chars:
            continue
        for sub_idx in range(0, len(body), max_chunk_chars):
            part = body[sub_idx : sub_idx + max_chunk_chars].strip()
            if len(part) < min_chunk_chars:
                continue
            cid = hashlib.sha256(f"{rel}::{sec_title}::{idx}::{sub_idx}".encode("utf-8")).hexdigest()[:16]
            chunks.append({
                "id": f"md:{cid}",
                "title": doc_title,
                "source": rel,
                "category": category,
                "section": sec_title,
                "content": part,
                "host": None,
                "feedback_score": 0,
            })
    return chunks


def index_markdown_paths(paths: list[str | Path]) -> dict:
    """Recursively index Markdown files or directories into SQLite knowledge_chunks + FTS5."""
    all_chunks: list[dict] = []
    files_scanned = 0

    for item in paths:
        p = Path(item)
        if not p.exists():
            continue
        if p.is_file() and p.suffix.lower() == ".md":
            files_scanned += 1
            all_chunks.extend(parse_markdown_to_chunks(p, root_dir=p.parent))
        elif p.is_dir():
            for md_file in sorted(p.rglob("*.md")):
                if any(part.startswith(".") for part in md_file.parts):
                    continue
                files_scanned += 1
                all_chunks.extend(parse_markdown_to_chunks(md_file, root_dir=p))

    indexed = memory.upsert_knowledge_chunks(all_chunks) if all_chunks else 0
    return {
        "ok": True,
        "files_scanned": files_scanned,
        "chunks_indexed": indexed,
    }
