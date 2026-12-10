"""Tamper-detection demo: academic transcript verification.

    python scripts/demo_tamper.py

Scenario: a university anchors the SHA-256 of Alice's transcript on a PQ-signed ledger. We then
show that (1) the genuine transcript verifies, (2) changing ONE BYTE of it is detected, (3) editing
the ledger file directly in SQLite is detected, (4) a smarter edit that also repairs the Merkle
root and block hash is still detected because the attacker cannot re-sign without the key.
Exit code 0 only if every step behaves as expected.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile

from pqchain import crypto_utils
from pqchain.block import Block, canonical_json, merkle_root
from pqchain.blockchain import Blockchain
from pqchain.mempool import Mempool
from pqchain.store import load_chain

DOC_ID = "alice-transcript-2026"
TRANSCRIPT = (b"UNIVERSITY OF EXAMPLE - OFFICIAL TRANSCRIPT\nStudent: Alice Example\n"
              b"CS101 A\nMATH201 A-\nCS350 B+\nCumulative GPA: 3.70\n")
results: list[tuple[str, bool]] = []


def verify(chain: Blockchain, doc_id: str, document: bytes) -> tuple[str, str]:
    """Same logic as the node's POST /verify: hash, ledger lookup, containing block + chain check."""
    hit = chain.locate(doc_id)
    if hit is None:
        return "not found", "no record for this id"
    block, tx = hit
    if not (chain.links_intact() and chain.validate_block_at(block.index)):
        return "tampered", "ledger failed validation"
    if hashlib.sha256(document).hexdigest() != tx["hash"]:
        return "tampered", "document hash differs from the recorded hash"
    return "verified", f"unaltered since {block.timestamp} (block time)"


def check(label: str, got: str, want: str, detail: str) -> None:
    ok = got == want
    results.append((label, ok))
    print(f"  -> {got.upper():9s} ({detail})   expected {want.upper()}: {'PASS' if ok else 'FAIL'}\n")


def propose(chain, mempool, pk, sk):
    from datetime import datetime, timezone
    txs = mempool.get_pending(chain.max_tx_per_block)
    tip = chain.tip
    b = Block(tip.index + 1, datetime.now(timezone.utc).isoformat(), tip.block_hash,
              merkle_root(txs), txs, pk)
    b.block_hash = b.compute_hash()
    b.signature = crypto_utils.sign(sk, bytes.fromhex(b.block_hash))
    chain.add_block(b)
    mempool.remove(t["doc_id"] for t in txs)
    return b


def main() -> int:
    pk, sk = crypto_utils.generate_keypair("ML-DSA-65")
    print(f"Signature scheme: ML-DSA-65 via {crypto_utils.backend_name('ML-DSA-65')}\n")
    with tempfile.TemporaryDirectory() as d:
        db = os.path.join(d, "ledger.db")
        chain = load_chain(db, authorized=[pk])
        mp = Mempool()

        print("1. The university records Alice's transcript hash on the ledger.")
        mp.add_transaction(hashlib.sha256(TRANSCRIPT).hexdigest(), DOC_ID, {"holder": "Alice Example"})
        for i in range(4):  # a few other students so the chain is not trivial
            mp.add_transaction(hashlib.sha256(f"other-{i}".encode()).hexdigest(), f"student-{i}", {})
        b = propose(chain, mp, pk, sk)
        print(f"   block {b.index} signed and appended, hash {b.block_hash[:16]}..., {len(b.transactions)} transactions")
        print("   (only the SHA-256 hash is stored; the transcript itself never touches the ledger)\n")

        print("2. A verifier checks the genuine transcript.")
        s, m = verify(chain, DOC_ID, TRANSCRIPT)
        check("genuine transcript verifies", s, "verified", m)

        print("3. Someone changes ONE BYTE (GPA 3.70 -> 3.90) and presents the altered transcript.")
        forged = TRANSCRIPT.replace(b"3.70", b"3.90")
        diff = sum(x != y for x, y in zip(TRANSCRIPT, forged))
        print(f"   bytes changed: {diff}")
        s, m = verify(chain, DOC_ID, forged)
        check("altered document detected", s, "tampered", m)

        print("4. An insider edits the ledger file directly: swaps the stored hash for the forged transcript's hash.")
        chain.store.close()
        con = sqlite3.connect(db)
        (data,) = con.execute("SELECT data FROM blocks WHERE idx=1").fetchone()
        old, new = hashlib.sha256(TRANSCRIPT).hexdigest(), hashlib.sha256(forged).hexdigest()
        con.execute("UPDATE blocks SET data=? WHERE idx=1", (data.replace(old, new),))
        con.commit(); con.close()
        reloaded = load_chain(db, authorized=[pk])
        print(f"   chain validation after reload: {reloaded.validate_chain()}")
        s, m = verify(reloaded, DOC_ID, forged)
        check("direct DB edit detected (forged doc no longer 'verifies')", s, "tampered", m)

        reloaded.store.close()
        print("5. A smarter insider also repairs the Merkle root and block hash, hoping to look consistent.")
        con = sqlite3.connect(db)
        (data,) = con.execute("SELECT data FROM blocks WHERE idx=1").fetchone()
        blk = Block.from_dict(json.loads(data))
        blk.merkle_root = merkle_root(blk.transactions)
        blk.block_hash = blk.compute_hash()           # signature is now stale: no private key to re-sign
        con.execute("UPDATE blocks SET block_hash=?, data=? WHERE idx=1",
                    (blk.block_hash, canonical_json(blk.to_dict()).decode("ascii")))
        con.commit(); con.close()
        reloaded = load_chain(db, authorized=[pk])
        print(f"   hash links consistent: {reloaded.links_intact()}  |  full validation (signatures): {reloaded.validate_chain()}")
        s, m = verify(reloaded, DOC_ID, forged)
        check("hash-repairing edit still detected (needs the proposer's private key to hide)", s, "tampered", m)
        ok_sig = reloaded.validate_block_at(1)
        reloaded.store.close()
        results.append(("signature check fails on the repaired block", not ok_sig))
        print(f"  -> signature/validation of block 1: {'FAIL (as it should)' if not ok_sig else 'passed'}   "
              f"expected FAIL: {'PASS' if not ok_sig else 'FAIL'}\n")

    passed = all(ok for _, ok in results)
    print("SUMMARY")
    for label, ok in results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    print("\nDEMO", "PASS" if passed else "FAIL")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
