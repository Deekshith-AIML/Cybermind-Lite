"""Lightweight local TF-IDF retriever for CyberMind Lite knowledge docs.

The corpus is intentionally small and local: Markdown files under
``backend/data/knowledge_base`` are chunked, tokenized, and scored with
TF-IDF cosine similarity. No external vector database or embedding service
is required.
"""

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any


BACKEND_DIR = Path(__file__).resolve().parents[1]
KNOWLEDGE_BASE_DIR = BACKEND_DIR / "data" / "knowledge_base"

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "for",
    "from",
    "in",
    "into",
    "is",
    "it",
    "of",
    "on",
    "or",
    "that",
    "the",
    "this",
    "to",
    "with",
}
_MAX_CHUNK_CHARS = 650


def _tokens(text: str) -> list[str]:
    return [
        token
        for token in _TOKEN_RE.findall(text.lower())
        if len(token) > 1 and token not in _STOPWORDS
    ]


def _clean_block(block: str) -> str:
    lines: list[str] = []
    for line in block.splitlines():
        cleaned = re.sub(r"^\s{0,3}#{1,6}\s+", "", line).strip()
        if cleaned:
            lines.append(cleaned)
    return " ".join(" ".join(lines).split())


def _chunks_for_text(text: str) -> list[str]:
    paragraphs = [
        cleaned
        for block in re.split(r"\n\s*\n", text)
        for cleaned in [_clean_block(block)]
        if cleaned
    ]

    chunks: list[str] = []
    current = ""
    for paragraph in paragraphs:
        pieces = [paragraph]
        if len(paragraph) > _MAX_CHUNK_CHARS:
            pieces = [
                piece.strip()
                for piece in re.split(r"(?<=[.!?])\s+", paragraph)
                if piece.strip()
            ] or [paragraph]

        for piece in pieces:
            if not current:
                current = piece
            elif len(current) + 1 + len(piece) <= _MAX_CHUNK_CHARS:
                current = f"{current} {piece}"
            else:
                chunks.append(current)
                current = piece
                while len(current) > _MAX_CHUNK_CHARS:
                    chunks.append(current[:_MAX_CHUNK_CHARS].rsplit(" ", 1)[0])
                    current = current[_MAX_CHUNK_CHARS :].lstrip()
    if current:
        chunks.append(current)
    return chunks


def _title_for(path: Path, text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            return stripped.lstrip("#").strip() or path.stem
    return path.stem


def _load_chunks() -> list[dict[str, Any]]:
    chunks: list[dict[str, Any]] = []
    chunk_number = 1

    for path in sorted(KNOWLEDGE_BASE_DIR.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        title = _title_for(path, text)
        for chunk_text in _chunks_for_text(text):
            # Repeat title tokens in the indexed text so MITRE/title queries
            # have a small, deterministic boost over body-only matches.
            indexed_text = f"{title} {title} {chunk_text}"
            chunks.append(
                {
                    "_number": chunk_number,
                    "id": f"KB{chunk_number}",
                    "source": path.name,
                    "title": title,
                    "snippet": chunk_text[:260].strip(),
                    "text": chunk_text,
                    "_tokens": _tokens(indexed_text),
                }
            )
            chunk_number += 1
    return chunks


def _tfidf_vector(tokens: list[str], idf: dict[str, float]) -> dict[str, float]:
    counts = Counter(tokens)
    return {
        token: (1.0 + math.log(count)) * idf.get(token, 1.0)
        for token, count in counts.items()
    }


def _cosine(left: dict[str, float], right: dict[str, float]) -> float:
    if not left or not right:
        return 0.0
    dot = sum(value * right.get(token, 0.0) for token, value in left.items())
    left_norm = math.sqrt(sum(value * value for value in left.values()))
    right_norm = math.sqrt(sum(value * value for value in right.values()))
    if left_norm == 0.0 or right_norm == 0.0:
        return 0.0
    return dot / (left_norm * right_norm)


def retrieve_knowledge(query: str, top_k: int = 2) -> list[dict]:
    """Return the highest-scoring local knowledge chunks for ``query``.

    Each result contains ``id``, ``source``, ``title``, ``snippet``, and
    ``score``. Scores are TF-IDF cosine similarities in ``[0.0, 1.0]``.
    """
    if top_k <= 0:
        return []

    query_tokens = _tokens(query)
    if not query_tokens:
        return []

    chunks = _load_chunks()
    if not chunks:
        return []

    document_frequency: Counter[str] = Counter()
    for chunk in chunks:
        document_frequency.update(set(chunk["_tokens"]))

    total_docs = len(chunks)
    idf = {
        token: math.log((total_docs + 1) / (frequency + 1)) + 1.0
        for token, frequency in document_frequency.items()
    }
    query_vector = _tfidf_vector(query_tokens, idf)

    scored: list[dict[str, Any]] = []
    for chunk in chunks:
        document_vector = _tfidf_vector(chunk["_tokens"], idf)
        score = _cosine(query_vector, document_vector)
        if score > 0:
            scored.append(
                {
                    "_number": chunk["_number"],
                    "id": chunk["id"],
                    "source": chunk["source"],
                    "title": chunk["title"],
                    "snippet": chunk["snippet"],
                    "score": round(score, 6),
                }
            )

    scored.sort(key=lambda item: (-float(item["score"]), int(item["_number"])))

    # Source diversity: take the best chunk of each distinct source in score
    # order first, then fill any remaining slots from lower-ranked chunks.
    # This keeps top_k results broad (one playbook cannot monopolize the
    # window) while preserving strict score ordering within the selection.
    selected: list[dict[str, Any]] = []
    filler: list[dict[str, Any]] = []
    seen_sources: set[str] = set()
    for item in scored:
        source = str(item["source"])
        if source not in seen_sources:
            seen_sources.add(source)
            selected.append(item)
            if len(selected) >= top_k:
                break
        else:
            filler.append(item)
    if len(selected) < top_k:
        selected.extend(filler[: top_k - len(selected)])

    return [
        {
            "id": item["id"],
            "source": item["source"],
            "title": item["title"],
            "snippet": item["snippet"],
            "score": item["score"],
        }
        for item in selected
    ]
