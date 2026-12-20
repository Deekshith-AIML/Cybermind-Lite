"""Local knowledge retriever for CyberMind Lite knowledge docs (Step C).

Default path (QDRANT_URL unset or unreachable): the original pure-Python
TF-IDF retriever. Markdown files under ``backend/data/knowledge_base`` are
chunked, tokenized, and scored with TF-IDF cosine similarity -- no vector
database or embedding service required.

Qdrant path (QDRANT_URL set and reachable): the same chunks are indexed
into the ``cybermind_playbooks`` collection with local embeddings -- an
Ollama embedding model when ``OLLAMA_EMBED_MODEL`` is configured, otherwise
a deterministic signed token-hash embedder (zero keys, stable across runs).
``retrieve_knowledge(...)`` then queries Qdrant and always applies the same
source-diversity selection as the TF-IDF path; any failure falls back to
TF-IDF so retrieval never hard-fails.
"""

import hashlib
import json
import math
import re
import threading
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Optional
from urllib import request as urlrequest

try:  # Package import when backend is imported as a package.
    from ..storage_config import (
        mark_qdrant_unreachable,
        ollama_base_url,
        ollama_embed_model,
        qdrant_active,
        qdrant_url,
    )
except ImportError:  # Script import with backend/ on sys.path.
    from storage_config import (
        mark_qdrant_unreachable,
        ollama_base_url,
        ollama_embed_model,
        qdrant_active,
        qdrant_url,
    )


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


def _apply_source_diversity(
    scored: list[dict[str, Any]], top_k: int
) -> list[dict[str, Any]]:
    """Take the best chunk of each distinct source in score order, then fill.

    This keeps top_k results broad (one playbook cannot monopolize the
    window) while preserving strict score ordering within the selection.
    Shared by the TF-IDF and Qdrant paths so both stay source-diverse.
    """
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
    return selected


# --- Qdrant backend (Step C) -----------------------------------------------

COLLECTION_NAME = "cybermind_playbooks"
_HASH_EMBED_DIM = 256

_index_ready = False
_index_lock = threading.Lock()
_embedder_lock = threading.Lock()
# (embed_fn, dim) -- resolved once so collection dimension stays consistent.
_embedder: Optional[tuple[Callable[[str], list[float]], int]] = None


def _hash_embed(text: str) -> list[float]:
    """Deterministic signed token-hash embedding (zero keys, stable runs)."""
    vector = [0.0] * _HASH_EMBED_DIM
    for token in _tokens(text):
        digest = hashlib.md5(token.encode("utf-8")).digest()
        index = int.from_bytes(digest[:4], "little") % _HASH_EMBED_DIM
        vector[index] += 1.0 if digest[4] % 2 == 0 else -1.0
    norm = math.sqrt(sum(value * value for value in vector))
    if norm > 0.0:
        vector = [value / norm for value in vector]
    return vector


def _ollama_embed(text: str) -> list[float]:
    """Embed one text with a local Ollama model (no paid API ever)."""
    model = ollama_embed_model()
    if not model:
        raise RuntimeError("OLLAMA_EMBED_MODEL is not configured")
    payload = json.dumps({"model": model, "prompt": text}).encode("utf-8")
    request = urlrequest.Request(
        f"{ollama_base_url()}/api/embeddings",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlrequest.urlopen(request, timeout=30) as response:
        data = json.loads(response.read().decode("utf-8"))
    vector = [float(value) for value in data.get("embedding") or []]
    if not vector:
        raise RuntimeError("Ollama returned an empty embedding")
    return vector


def _resolve_embedder() -> tuple[Callable[[str], list[float]], int]:
    """Return the sticky (embed_fn, dim): Ollama when configured, else hash."""
    global _embedder
    if _embedder is not None:
        return _embedder
    with _embedder_lock:
        if _embedder is not None:
            return _embedder
        if ollama_embed_model():
            try:
                probe = _ollama_embed("dimension probe")
                _embedder = (_ollama_embed, len(probe))
                return _embedder
            except Exception:
                pass  # Ollama not running -> deterministic hash fallback.
        _embedder = (_hash_embed, _HASH_EMBED_DIM)
        return _embedder


def _qdrant_client():
    from qdrant_client import QdrantClient

    return QdrantClient(url=qdrant_url(), timeout=10)


def ensure_qdrant_index() -> bool:
    """Index all knowledge_base playbooks into Qdrant once; True when ready.

    Idempotent: points are upserted by stable chunk number, and the
    collection is rebuilt when its dimension or chunk count no longer
    matches the local corpus. Any failure marks Qdrant unreachable so the
    caller falls back to TF-IDF.
    """
    global _index_ready
    if _index_ready:
        return True
    if not qdrant_active():
        return False
    with _index_lock:
        if _index_ready:
            return True
        try:
            from qdrant_client.models import Distance, PointStruct, VectorParams

            chunks = _load_chunks()
            if not chunks:
                return False
            embed, dim = _resolve_embedder()
            client = _qdrant_client()

            needs_recreate = True
            if client.collection_exists(COLLECTION_NAME):
                try:
                    info = client.get_collection(COLLECTION_NAME)
                    existing_dim = int(info.config.params.vectors.size)
                    existing_count = int(
                        client.count(collection_name=COLLECTION_NAME, exact=True).count
                    )
                    needs_recreate = (
                        existing_dim != dim or existing_count != len(chunks)
                    )
                except Exception:
                    needs_recreate = True
                if needs_recreate:
                    client.delete_collection(COLLECTION_NAME)
            if not client.collection_exists(COLLECTION_NAME):
                client.create_collection(
                    collection_name=COLLECTION_NAME,
                    vectors_config=VectorParams(size=dim, distance=Distance.COSINE),
                )

            points = []
            for chunk in chunks:
                # Repeat title tokens, mirroring the TF-IDF indexed_text boost.
                vector = embed(
                    f"{chunk['title']} {chunk['title']} {chunk['text']}"
                )
                points.append(
                    PointStruct(
                        id=int(chunk["_number"]),
                        vector=vector,
                        payload={
                            "kb_id": chunk["id"],
                            "source": chunk["source"],
                            "title": chunk["title"],
                            "snippet": chunk["snippet"],
                        },
                    )
                )
            client.upsert(collection_name=COLLECTION_NAME, points=points, wait=True)
            _index_ready = True
            return True
        except Exception:
            mark_qdrant_unreachable()
            return False


def _qdrant_search(query: str, top_k: int) -> Optional[list[dict]]:
    """Query the playbook collection; ``None`` means fall back to TF-IDF."""
    if not ensure_qdrant_index():
        return None
    embed, _dim = _resolve_embedder()
    client = _qdrant_client()
    # Over-fetch so source diversity still has a broad pool to choose from.
    limit = max(top_k * 6, 24)
    response = client.query_points(
        collection_name=COLLECTION_NAME,
        query=embed(query),
        limit=limit,
        with_payload=True,
    )

    scored: list[dict[str, Any]] = []
    for point in response.points:
        score = float(point.score)
        if score <= 0:
            continue
        payload = point.payload or {}
        scored.append(
            {
                "_number": int(point.id),
                "id": str(payload.get("kb_id") or f"KB{point.id}"),
                "source": str(payload.get("source") or ""),
                "title": str(payload.get("title") or ""),
                "snippet": str(payload.get("snippet") or ""),
                "score": round(score, 6),
            }
        )
    if not scored:
        return None

    scored.sort(key=lambda item: (-float(item["score"]), int(item["_number"])))
    selected = _apply_source_diversity(scored, top_k)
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


def rag_backend() -> str:
    """Active RAG backend name for ``GET /api/health``."""
    return "qdrant" if qdrant_active() else "tfidf"


def retrieve_knowledge(query: str, top_k: int = 2) -> list[dict]:
    """Return the highest-scoring local knowledge chunks for ``query``.

    Each result contains ``id``, ``source``, ``title``, ``snippet``, and
    ``score``. Scores are cosine similarities in ``[0.0, 1.0]`` (TF-IDF or
    Qdrant, depending on which backend is active).
    """
    if top_k <= 0:
        return []

    query_tokens = _tokens(query)
    if not query_tokens:
        return []

    # Step C: Qdrant first when configured and reachable; any failure or
    # empty selection falls through to the local TF-IDF path unchanged.
    if qdrant_active():
        try:
            results = _qdrant_search(query, top_k)
        except Exception:
            mark_qdrant_unreachable()
            results = None
        if results:
            return results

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

    # Source diversity (shared with the Qdrant path): best chunk per distinct
    # source first, then fill remaining slots from lower-ranked chunks.
    selected = _apply_source_diversity(scored, top_k)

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
