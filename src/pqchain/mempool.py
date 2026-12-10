"""In-memory pool of pending transactions (FIFO)."""
from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class DuplicateDocumentError(ValueError):
    """doc_id already pending (or already on the chain)."""


class Mempool:
    def __init__(self):
        self._txs: list[dict] = []
        self._lock = threading.Lock()

    def add_transaction(self, doc_hash: str, doc_id: str, metadata: dict | None = None,
                        timestamp: str | None = None) -> dict:
        """Queue ``{doc_id, hash, timestamp, metadata}``. Duplicate pending doc_id raises."""
        if not isinstance(doc_id, str) or not doc_id.strip():
            raise ValueError("doc_id must be a non-empty string")
        doc_id = doc_id.strip()  # whitespace-insensitive, case-sensitive
        if not isinstance(doc_hash, str) or not _HEX64.match(doc_hash):
            raise ValueError("doc_hash must be 64 lowercase hex characters (SHA-256)")
        if metadata is not None and not isinstance(metadata, dict):
            raise ValueError("metadata must be an object")
        try:
            json.dumps(metadata, allow_nan=False)
        except (ValueError, TypeError) as e:
            raise ValueError(f"metadata must be finite JSON: {e}") from e
        tx = {"doc_id": doc_id, "hash": doc_hash,
              "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
              "metadata": dict(metadata or {})}
        with self._lock:
            if any(t["doc_id"] == doc_id for t in self._txs):
                raise DuplicateDocumentError(f"doc_id {doc_id!r} already pending")
            self._txs.append(tx)
        return tx

    def get_pending(self, max_n: int) -> list[dict]:
        """First ``max_n`` pending transactions, oldest first. Does not remove them."""
        with self._lock:
            return [dict(t) for t in self._txs[:max(0, max_n)]]

    def remove(self, doc_ids) -> None:
        """Drop transactions once they are on the chain."""
        gone = set(doc_ids)
        with self._lock:
            self._txs = [t for t in self._txs if t["doc_id"] not in gone]

    def __len__(self) -> int:
        return len(self._txs)

    def has(self, doc_id: str) -> bool:
        return any(t["doc_id"] == doc_id for t in self._txs)
