"""Single place where tests touch src/pqchain.

Interfaces are guessed from PLAN.md section 3 + spec section D, written before
src/ existed. When Dwight's code lands, reconcile ONLY this file (see TEST-SPEC.md,
"Assumptions to reconcile"). Tests never import pqchain directly.
"""
import copy
import hashlib
import json

import pytest

SCHEMES = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ECDSA-P256"]
DEFAULT = "ML-DSA-65"
# FIPS 204 / P-256 sizes in bytes: (public key, signature upper bound for ECDSA DER)
PK_SIZE = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
SIG_SIZE = {"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}

pq = pytest.importorskip("pqchain", reason="src/pqchain not importable (pip install -e .)")
from pqchain import crypto_utils as cu  # noqa: E402
from pqchain import block as blk  # noqa: E402
from pqchain import blockchain as bc  # noqa: E402


class Rejected(Exception):
    pass


# ---------- crypto ----------
def keypair(scheme=DEFAULT):
    """-> (public_key: bytes, private_key: bytes)"""
    return cu.generate_keypair(scheme)


def sign(sk, msg: bytes, scheme=DEFAULT):
    return cu.sign(sk, msg, scheme)


def verify(pk, msg: bytes, sig, scheme=DEFAULT) -> bool:
    return cu.verify(pk, msg, sig, scheme)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---------- transactions / blocks ----------
def make_tx(doc_id, content=b"doc", ts="2026-12-10T10:00:00+00:00", meta=None):
    return {"doc_id": doc_id, "hash": sha(content), "timestamp": ts, "metadata": meta or {}}


def merkle(txs):
    """merkle_root over a list of transactions"""
    return blk.merkle_root(txs)


def _hash_msg(h):
    """What bytes are signed for a block hash. Spec: signature = Sign(sk, block_hash)."""
    return bytes.fromhex(h) if isinstance(h, str) else h


def build_block(chain, txs, sk, pk, *, timestamp=None, index=None, prev_hash=None, scheme=DEFAULT):
    """Build+sign a block exactly as spec section C. Keyword overrides let tests forge fields."""
    tip = tip_of(chain)
    b = blk.Block(
        index=tip.index + 1 if index is None else index,
        timestamp=timestamp or now_after(tip),
        prev_hash=tip.block_hash if prev_hash is None else prev_hash,
        merkle_root=merkle(txs),
        transactions=txs,
        proposer_pubkey=pk,
    )
    return resign(b, sk, scheme)


def resign(b, sk, scheme=DEFAULT):
    """Recompute hash and signature (a *correctly* signed block with whatever fields it now has)."""
    b.block_hash = b.compute_hash()
    b.signature = cu.sign(sk, _hash_msg(b.block_hash), scheme)
    return b


def rehash_only(b):
    """Fix block_hash after tampering but keep the OLD signature."""
    b.block_hash = b.compute_hash()
    return b


def now_after(tip):
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc)).isoformat()


# ---------- chain ----------
def new_chain(authorized_pks, **kw):
    return bc.Blockchain(authorized=list(authorized_pks), **kw)


def tip_of(chain):
    return chain.chain[-1]


def blocks_of(chain):
    return chain.chain


def try_add(chain, block) -> bool:
    """True if accepted, False if rejected (bool return OR any validation exception)."""
    try:
        r = chain.add_block(block)
    except (ValueError, Rejected, bc.InvalidBlockError if hasattr(bc, "InvalidBlockError") else ValueError):
        return False
    return True if r is None else bool(r)


def is_valid(chain) -> bool:
    try:
        r = chain.validate_chain()
    except (ValueError, bc.InvalidBlockError if hasattr(bc, "InvalidBlockError") else ValueError):
        return False
    return True if r is None else bool(r)


def find(chain, doc_id):
    return chain.find_document(doc_id)


def grow(chain, n, sk, pk, scheme=DEFAULT, start=0):
    """Append n valid one-tx blocks. Returns the doc_ids used."""
    ids = []
    for i in range(start, start + n):
        t = make_tx(f"doc-{i}", f"content-{i}".encode())
        assert try_add(chain, build_block(chain, [t], sk, pk, scheme=scheme)), f"valid block {i} rejected"
        ids.append(t["doc_id"])
    return ids


# ---------- mempool / store / api (steps 4-5; reconcile when they land) ----------
def new_mempool():
    from pqchain import mempool as mp
    return mp.Mempool()


def store_open(path, authorized):
    """Open/create the SQLite ledger at path and return a chain loaded from it."""
    from pqchain import store as st
    return st.load_chain(str(path), authorized=list(authorized)) if hasattr(st, "load_chain") \
        else bc.Blockchain(authorized=list(authorized), store=st.Store(str(path)))


def make_client(tmp_path, pk, sk):
    from fastapi.testclient import TestClient
    from pqchain import node
    app = node.create_app(db_path=str(tmp_path / "ledger.db"), public_key=pk, private_key=sk, authorized=[pk])
    return TestClient(app)
