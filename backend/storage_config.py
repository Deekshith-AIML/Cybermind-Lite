"""Optional dual-backend storage configuration for CyberMind Lite (Step C).

Reads ``POSTGRES_URL`` / ``QDRANT_URL`` / ``OLLAMA_EMBED_MODEL`` /
``OLLAMA_BASE_URL`` from the environment (or a local ``.env``, matching
``llm_factory``) and exposes cached reachability probes:

    postgres_url() / qdrant_url()   raw URL, or ``None`` when unset/blank
    postgres_active()               True only when POSTGRES_URL is set AND reachable
    qdrant_active()                 True only when QDRANT_URL is set AND reachable
    ollama_embed_model()            optional local Ollama embedding model name
    ollama_base_url()               local Ollama server base URL

Fallback contract: an unset URL (or an unreachable service) keeps the
platform on the zero-cost local stack -- SQLite history + TF-IDF RAG +
SQLite LangGraph checkpoints -- so every offline test, demo, and plain
``uvicorn`` run keeps working with zero extra services and zero API keys.

Probe cache semantics:

* a successful probe is sticky for the process lifetime;
* a failed probe is retried after REPROBE_SECONDS so a stack started later
  (``docker compose up -d postgres qdrant``) is picked up without a restart;
* operations failing mid-flight can call ``mark_postgres_unreachable()`` /
  ``mark_qdrant_unreachable()`` to flip back to the local stack quickly.

Only boolean reachability results are cached. URLs (which may embed
credentials) are never logged, printed, or persisted.
"""

import os
import threading
import time
from typing import Callable, Optional
from urllib import error as urlerror
from urllib import request as urlrequest

from dotenv import load_dotenv

load_dotenv()

PROBE_TIMEOUT_SECONDS = 2.0
REPROBE_SECONDS = 60.0

_PROBE_LOCK = threading.Lock()
# url -> (monotonic timestamp of last probe, active?)
_POSTGRES_PROBES: dict[str, tuple[float, bool]] = {}
_QDRANT_PROBES: dict[str, tuple[float, bool]] = {}


def postgres_url() -> Optional[str]:
    """Configured PostgreSQL URL, or ``None`` when unset/blank."""
    value = (os.getenv("POSTGRES_URL") or "").strip()
    return value or None


def qdrant_url() -> Optional[str]:
    """Configured Qdrant URL, or ``None`` when unset/blank."""
    value = (os.getenv("QDRANT_URL") or "").strip()
    return value or None


def ollama_embed_model() -> Optional[str]:
    """Optional Ollama embedding model (``None`` -> deterministic fallback)."""
    value = (os.getenv("OLLAMA_EMBED_MODEL") or "").strip()
    return value or None


def ollama_base_url() -> str:
    """Local Ollama server base URL (default matches llm_factory)."""
    value = (os.getenv("OLLAMA_BASE_URL") or "").strip()
    return (value or "http://localhost:11434").rstrip("/")


def _probe_postgres(url: str) -> bool:
    """True when ``url`` accepts a fast authenticated connection.

    The exception is intentionally swallowed: driver errors can echo parts
    of the connection string, and only the boolean result is cached.
    """
    try:
        import psycopg
    except Exception:
        return False
    try:
        with psycopg.connect(url, connect_timeout=max(1, int(PROBE_TIMEOUT_SECONDS))):
            pass
        return True
    except Exception:
        return False


def _probe_qdrant(url: str) -> bool:
    """True when a Qdrant server answers HTTP on ``url``."""
    target = url.rstrip("/") + "/collections"
    try:
        with urlrequest.urlopen(target, timeout=PROBE_TIMEOUT_SECONDS) as response:
            return int(response.status) < 500
    except urlerror.HTTPError as exc:
        # The server answered (e.g. 401 when an API key is required): it is up.
        return int(exc.code) < 500
    except Exception:
        return False


def _cached_probe(
    cache: dict[str, tuple[float, bool]],
    url: Optional[str],
    prober: Callable[[str], bool],
) -> bool:
    """Cached reachability check: success is sticky, failure retries later."""
    if not url:
        return False
    with _PROBE_LOCK:
        entry = cache.get(url)
        if entry is not None:
            checked_at, active = entry
            if active:
                return True
            if time.monotonic() - checked_at < REPROBE_SECONDS:
                return False
    active = prober(url)  # Slow I/O happens outside the lock.
    with _PROBE_LOCK:
        cache[url] = (time.monotonic(), bool(active))
    return bool(active)


def postgres_active() -> bool:
    """True when POSTGRES_URL is set and PostgreSQL is reachable."""
    return _cached_probe(_POSTGRES_PROBES, postgres_url(), _probe_postgres)


def qdrant_active() -> bool:
    """True when QDRANT_URL is set and Qdrant is reachable."""
    return _cached_probe(_QDRANT_PROBES, qdrant_url(), _probe_qdrant)


def mark_postgres_unreachable() -> None:
    """Pin PostgreSQL as unreachable for one retry window after a failed op."""
    url = postgres_url()
    if url:
        with _PROBE_LOCK:
            _POSTGRES_PROBES[url] = (time.monotonic(), False)


def mark_qdrant_unreachable() -> None:
    """Pin Qdrant as unreachable for one retry window after a failed op."""
    url = qdrant_url()
    if url:
        with _PROBE_LOCK:
            _QDRANT_PROBES[url] = (time.monotonic(), False)


def reset_probes() -> None:
    """Forget all cached probe results (utility for tests/diagnostics)."""
    with _PROBE_LOCK:
        _POSTGRES_PROBES.clear()
        _QDRANT_PROBES.clear()
