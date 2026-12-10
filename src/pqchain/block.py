"""Block, canonical serialization and Merkle root.

Canonical form: compact JSON with sorted keys and ASCII escapes (``json.dumps(...,
sort_keys=True, separators=(",", ":"))``). Strings are never normalised, so distinct
Unicode ids stay distinct. Fields are named inside JSON, so there is no bare concatenation.

Header hash = SHA-256(canonical JSON of {index, timestamp, prev_hash, merkle_root,
proposer_pubkey(hex)}). The signature and the transactions are *not* in the header; the
transactions are committed through ``merkle_root``.

Merkle tree: leaf = SHA256(0x00 || canonical(tx)); node = SHA256(0x01 || left || right).
An odd node is promoted unchanged to the next level (it is NOT duplicated), so
[a,b,c] and [a,b,c,c] have different roots. Empty list -> SHA256(b"").
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_root(transactions: list[dict]) -> str:
    """Hex Merkle root of a list of transaction dicts."""
    if not transactions:
        return sha256_hex(b"")
    level = [hashlib.sha256(b"\x00" + canonical_json(t)).digest() for t in transactions]
    while len(level) > 1:
        nxt = [hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest()
               for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


@dataclass
class Block:
    index: int
    timestamp: str
    prev_hash: str
    merkle_root: str
    transactions: list = field(default_factory=list)
    proposer_pubkey: bytes = b""
    block_hash: str = ""
    signature: bytes = b""

    def header(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "merkle_root": self.merkle_root,
            "proposer_pubkey": bytes(self.proposer_pubkey).hex(),
        }

    def compute_hash(self) -> str:
        return sha256_hex(canonical_json(self.header()))

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "merkle_root": self.merkle_root,
            "transactions": json.loads(json.dumps(self.transactions)),
            "proposer_pubkey": bytes(self.proposer_pubkey).hex(),
            "block_hash": self.block_hash,
            "signature": bytes(self.signature).hex(),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        """Parse a dict from ``to_dict``. Raises ValueError on any malformed input."""
        try:
            if not isinstance(d, dict):
                raise TypeError("block must be an object")
            index = d["index"]
            if not isinstance(index, int) or isinstance(index, bool):
                raise TypeError("index must be an int")
            for k in ("timestamp", "prev_hash", "merkle_root", "block_hash"):
                if not isinstance(d[k], str):
                    raise TypeError(f"{k} must be a string")
            if not isinstance(d["transactions"], list):
                raise TypeError("transactions must be a list")
            return cls(
                index=index,
                timestamp=d["timestamp"],
                prev_hash=d["prev_hash"],
                merkle_root=d["merkle_root"],
                transactions=json.loads(json.dumps(d["transactions"])),
                proposer_pubkey=bytes.fromhex(d["proposer_pubkey"]),
                block_hash=d["block_hash"],
                signature=bytes.fromhex(d["signature"]),
            )
        except (KeyError, TypeError, ValueError) as e:
            raise ValueError(f"malformed block: {e}") from e
