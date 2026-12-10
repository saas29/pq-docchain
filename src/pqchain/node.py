"""FastAPI node: submit, propose, receive_block, verify, chain.

Run:  python -m pqchain.node --db ledger.db --keyfile node-keys.json --port 8000
(the keyfile is created on first start; keep it private, it holds the signing key).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from typing import Optional

from fastapi import Body, FastAPI, File, Form, HTTPException, UploadFile

from . import crypto_utils
from .block import Block, merkle_root
from .blockchain import Blockchain, InvalidBlockError
from .mempool import DuplicateDocumentError, Mempool
from .store import Store


def _reject_constant(name: str):
    raise ValueError(f"non-finite number {name} not allowed")


def create_app(db_path: str, public_key: bytes, private_key: bytes, authorized=None,
               scheme: str = crypto_utils.DEFAULT_SCHEME, max_tx_per_block: int = 10,
               peers=(), round_robin: bool = False, http=None) -> FastAPI:
    """``peers``: base URLs of the other nodes. ``round_robin``: enforce proposer = authorized[height % n].
    ``http``: object with ``post(url, json=)`` / ``get(url, params=)`` (default: httpx; tests may inject)."""
    authorized = [public_key] if authorized is None else list(authorized)
    chain = Blockchain(authorized=authorized, scheme=scheme, store=Store(db_path),
                       max_tx_per_block=max_tx_per_block, round_robin=round_robin)
    if not chain.validate_chain():
        raise RuntimeError(f"ledger {db_path} failed validation on start-up; refusing to serve it")
    mempool = Mempool()
    peers = [p.rstrip("/") for p in peers]
    if http is None:
        import httpx
        http = httpx.Client(timeout=30)
    lock = threading.RLock()
    app = FastAPI(title="pqchain node", version="0.1.0")
    app.state.chain, app.state.mempool = chain, mempool

    @app.post("/submit", status_code=202)
    async def submit(file: UploadFile = File(...), doc_id: str = Form(...), metadata: str = Form("{}")):
        """Hash an uploaded document and queue the transaction. The document is not stored."""
        try:
            meta = json.loads(metadata, parse_constant=_reject_constant)
        except ValueError:
            raise HTTPException(400, "metadata must be finite JSON (no NaN/Infinity)")
        digest = hashlib.sha256(await file.read()).hexdigest()
        doc_id = doc_id.strip()  # F5: surrounding whitespace is ignored; ids stay case-sensitive
        if not doc_id:
            raise HTTPException(400, "doc_id must not be empty")
        with lock:
            if chain.find_document(doc_id) is not None:
                raise HTTPException(409, f"doc_id {doc_id!r} is already on the ledger")
            try:
                tx = mempool.add_transaction(digest, doc_id, meta)
            except DuplicateDocumentError as e:
                raise HTTPException(409, str(e))
            except ValueError as e:
                raise HTTPException(400, str(e))
        for peer in peers:
            try:
                http.post(f"{peer}/receive_tx", json=tx)
            except Exception:
                pass  # best effort; peer may be down
        return {"status": "pending", **tx}

    @app.post("/receive_tx", status_code=202)
    def receive_tx(tx: dict = Body(...)):
        """Accept a pending transaction gossiped by a peer (no re-gossip)."""
        ts = tx.get("timestamp")
        try:
            from .blockchain import parse_ts
            if abs(parse_ts(ts) - datetime.now(timezone.utc)) > chain.clock_skew:
                raise InvalidBlockError("timestamp outside allowed clock skew")
        except InvalidBlockError as e:
            raise HTTPException(400, f"bad transaction timestamp: {e}")
        with lock:
            if chain.find_document(tx.get("doc_id", "")) is not None:
                return {"status": "already on ledger"}
            try:
                mempool.add_transaction(tx.get("hash"), tx.get("doc_id"), tx.get("metadata"), tx.get("timestamp"))
            except DuplicateDocumentError:
                return {"status": "already pending"}
            except ValueError as e:
                raise HTTPException(400, str(e))
        return {"status": "pending"}

    def sync_from(peer: str) -> int:
        """Catch up: fetch blocks after our tip from ``peer`` and append them. Returns blocks added."""
        added = 0
        r = http.get(f"{peer}/chain", params={"start": len(chain.chain)})  # network I/O: no lock held
        if r.status_code != 200:
            return 0
        with lock:
            for d in r.json()["chain"]:
                b = Block.from_dict(d)
                if b.index != len(chain.chain):
                    continue
                chain.add_block(b, check_clock=False)  # future-dated blocks are still rejected
                mempool.remove(t["doc_id"] for t in b.transactions)
                added += 1
        return added

    def sync_all() -> int:
        total = 0
        for peer in peers:
            try:
                total += sync_from(peer)
            except Exception:
                continue  # peer down or sent bad data
        return total

    @app.post("/sync")
    def sync():
        total = sync_all()
        return {"added": total, "length": len(chain.chain), "tip": chain.tip.block_hash}

    @app.get("/status")
    def status():
        with lock:
            h = len(chain.chain)
            exp = chain.expected_proposer(h) if round_robin else None
            return {"height": h, "tip": chain.tip.block_hash, "pending": len(mempool),
                    "my_turn": (exp == public_key) if round_robin else True,
                    "next_proposer_pubkey": exp.hex() if exp else None, "round_robin": round_robin}

    @app.post("/propose")
    def propose():
        """Build, sign and append a block from pending transactions, then broadcast it."""
        if round_robin and peers:
            sync_all()  # M2: catch up before deciding whose turn it is (no lock held while on the network)
        with lock:
            txs = mempool.get_pending(chain.max_tx_per_block)
            if not txs:
                return {"status": "nothing to propose", "pending": 0}
            if round_robin and chain.expected_proposer(len(chain.chain)) != public_key:
                raise HTTPException(409, "not this node's turn to propose (round-robin)")
            tip = chain.tip
            b = Block(index=tip.index + 1,
                      timestamp=datetime.now(timezone.utc).isoformat(),
                      prev_hash=tip.block_hash, merkle_root=merkle_root(txs),
                      transactions=txs, proposer_pubkey=public_key)
            b.block_hash = b.compute_hash()
            b.signature = crypto_utils.sign(private_key, bytes.fromhex(b.block_hash), scheme)
            try:
                chain.add_block(b)
            except InvalidBlockError as e:
                raise HTTPException(409, f"own block rejected: {e}")
            mempool.remove(t["doc_id"] for t in txs)
            block_dict = b.to_dict()
        for peer in peers:  # M1: broadcast after releasing the lock, so a behind peer can call /chain back
            try:
                http.post(f"{peer}/receive_block", json=block_dict)
            except Exception:
                pass  # peer down: it catches up later via /sync
        return {"status": "proposed", "block": block_dict}

    @app.post("/receive_block")
    def receive_block(body: dict = Body(...)):
        """Validate (spec section D) and append a block from a peer."""
        try:
            b = Block.from_dict(body)
        except ValueError as e:
            raise HTTPException(400, str(e))
        if b.index > len(chain.chain):  # we are behind: catch up first (no lock held on the network)
            for peer in peers:
                try:
                    sync_from(peer)
                except Exception:
                    continue
                if b.index <= len(chain.chain):
                    break
        with lock:
            if b.index < len(chain.chain) and chain.chain[b.index] == b:
                return {"status": "already known", "index": b.index, "block_hash": b.block_hash}
            try:
                chain.add_block(b)
            except InvalidBlockError as e:
                raise HTTPException(400, f"block rejected: {e}")
            mempool.remove(t["doc_id"] for t in b.transactions)
        return {"status": "accepted", "index": b.index, "block_hash": b.block_hash}

    def _verdict(doc_id: str, doc_hash: Optional[str], full: bool):
        with lock:
            hit = chain.locate(doc_id)
            if hit is None:
                return 404, {"status": "not found", "doc_id": doc_id,
                             "message": "document id not found in ledger"}
            block, tx = hit
            chain_ok = chain.validate_chain() if full else (
                chain.links_intact() and chain.validate_block_at(block.index))
            info = {"doc_id": doc_id, "block_index": block.index, "block_hash": block.block_hash,
                    "recorded_at": block.timestamp, "submitted_at": tx["timestamp"], "chain_valid": chain_ok}
            if not chain_ok:
                return 200, {**info, "status": "tampered",
                             "message": "ledger failed validation: the recorded block or chain was altered"}
            if doc_hash is None:
                return 200, {**info, "status": "recorded", "hash": tx["hash"],
                             "message": "record found and chain valid; upload the document (POST) to compare"}
            if doc_hash != tx["hash"]:
                return 200, {**info, "status": "tampered",
                             "message": "document does not match the recorded hash (tampered or wrong id)"}
            return 200, {**info, "status": "verified",
                         "message": f"verified, unaltered since {block.timestamp} (block time)"}

    def _respond(code_body):
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=code_body[0], content=code_body[1])

    @app.post("/verify/{doc_id}")
    async def verify_document(doc_id: str, file: UploadFile = File(...), full: bool = False):
        doc_id = doc_id.strip()
        h = hashlib.sha256(await file.read()).hexdigest()
        return _respond(_verdict(doc_id, h, full))

    @app.get("/verify/{doc_id}")
    def lookup(doc_id: str, full: bool = False):
        """Ledger record and chain validity for ``doc_id`` without a document."""
        doc_id = doc_id.strip()
        return _respond(_verdict(doc_id, None, full))

    @app.get("/chain")
    def get_chain(start: int = 0):
        with lock:
            blocks = chain.chain[max(0, start):]
            return {"length": len(chain.chain), "tip": chain.tip.block_hash,
                    "chain": [b.to_dict() for b in blocks]}

    return app


def _load_or_create_keys(path: str, scheme: str):
    if os.path.exists(path):
        d = json.load(open(path))
        return bytes.fromhex(d["public_key"]), bytes.fromhex(d["private_key"])
    pk, sk = crypto_utils.generate_keypair(scheme)
    with open(path, "w") as f:
        json.dump({"scheme": scheme, "public_key": pk.hex(), "private_key": sk.hex()}, f)
    return pk, sk


def create_app_from_config(config_path: str, node_id: str, db_path: str, keyfile: str) -> FastAPI:
    """Build a cluster node from a JSON config (see ``scripts/run_cluster.py``)."""
    cfg = json.load(open(config_path))
    scheme = cfg.get("scheme", crypto_utils.DEFAULT_SCHEME)
    nodes = cfg["nodes"]
    authorized = [bytes.fromhex(n["public_key"]) for n in nodes]
    me = next(n for n in nodes if n["id"] == node_id)
    d = json.load(open(keyfile))
    pk, sk = bytes.fromhex(d["public_key"]), bytes.fromhex(d["private_key"])
    if pk != bytes.fromhex(me["public_key"]):
        raise SystemExit(f"keyfile {keyfile} does not match public key of {node_id} in {config_path}")
    peers = [n["url"] for n in nodes if n["id"] != node_id]
    return create_app(db_path, pk, sk, authorized=authorized, scheme=scheme,
                      peers=peers, round_robin=True)


def main() -> None:
    p = argparse.ArgumentParser(description="pqchain single-node API")
    p.add_argument("--db", default="ledger.db")
    p.add_argument("--keyfile", default="node-keys.json")
    p.add_argument("--scheme", default=crypto_utils.DEFAULT_SCHEME, choices=crypto_utils.MLDSA_SCHEMES)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--config", help="cluster JSON config (multi-node round-robin mode)")
    p.add_argument("--node-id", help="this node's id in the cluster config")
    a = p.parse_args()
    if a.config:
        import uvicorn
        uvicorn.run(create_app_from_config(a.config, a.node_id, a.db, a.keyfile),
                    host=a.host, port=a.port, log_level="warning")
        return
    pk, sk = _load_or_create_keys(a.keyfile, a.scheme)
    import uvicorn
    uvicorn.run(create_app(a.db, pk, sk, scheme=a.scheme), host=a.host, port=a.port)


if __name__ == "__main__":
    main()
