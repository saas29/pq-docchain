"""Append-only SQLite ledger. One row per block; the block is stored as canonical JSON.

The store only inserts and reads. Integrity comes from chain validation on load: editing
the file behind the node's back makes ``Blockchain.validate_chain()`` fail.
"""
from __future__ import annotations

import json
import sqlite3

from .block import Block, canonical_json


class Store:
    def __init__(self, path: str):
        self.path = path
        self._con = sqlite3.connect(path, check_same_thread=False)
        self._con.execute(
            "CREATE TABLE IF NOT EXISTS blocks ("
            "idx INTEGER PRIMARY KEY, block_hash TEXT NOT NULL UNIQUE, data TEXT NOT NULL)")
        self._con.commit()

    def append_block(self, block: Block) -> None:
        self._con.execute("INSERT INTO blocks (idx, block_hash, data) VALUES (?, ?, ?)",
                          (block.index, block.block_hash, canonical_json(block.to_dict()).decode("ascii")))
        self._con.commit()

    def load_blocks(self) -> list[Block]:
        rows = self._con.execute("SELECT data FROM blocks ORDER BY idx").fetchall()
        return [Block.from_dict(json.loads(r[0])) for r in rows]

    def count(self) -> int:
        return self._con.execute("SELECT COUNT(*) FROM blocks").fetchone()[0]

    def close(self) -> None:
        self._con.close()


def load_chain(path: str, authorized=(), **kw):
    """Open (or create) the ledger at ``path`` and return a Blockchain backed by it.

    The loaded chain is NOT trusted: call ``validate_chain()`` (the node does on start-up).
    """
    from .blockchain import Blockchain
    return Blockchain(authorized=authorized, store=Store(path), **kw)
