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


def create_app(db_path: str, public_key: bytes, private_key: bytes, authorized=None,
               scheme: str = crypto_utils.DEFAULT_SCHEME, max_tx_per_block: int = 10) -> FastAPI:
    authorized = [public_key] if authorized is None else list(authorized)
    chain = Blockchain(authorized=authorized, scheme=scheme, store=Store(db_path),
                       max_tx_per_block=max_tx_per_block)
    if not chain.validate_chain():
        raise RuntimeError(f"ledger {db_path} failed validation on start-up; refusing to serve it")
    mempool = Mempool()
    lock = threading.RLock()
    app = FastAPI(title="pqchain node", version="0.1.0")
    app.state.chain, app.state.mempool = chain, mempool

    @app.post("/submit", status_code=202)
    async def submit(file: UploadFile = File(...), doc_id: str = Form(...), metadata: str = Form("{}")):
        """Hash an uploaded document and queue the transaction. The document is not stored."""
        try:
            meta = json.loads(metadata)
        except ValueError:
            raise HTTPException(400, "metadata must be JSON")
        digest = hashlib.sha256(await file.read()).hexdigest()
        with lock:
            if chain.find_document(doc_id) is not None:
                raise HTTPException(409, f"doc_id {doc_id!r} is already on the ledger")
            try:
                tx = mempool.add_transaction(digest, doc_id, meta)
            except DuplicateDocumentError as e:
                raise HTTPException(409, str(e))
            except ValueError as e:
                raise HTTPException(400, str(e))
        return {"status": "pending", **tx}

    @app.post("/propose")
    def propose():
        """Build, sign and append a block from pending transactions."""
        with lock:
            txs = mempool.get_pending(chain.max_tx_per_block)
            if not txs:
                return {"status": "nothing to propose", "pending": 0}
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
            return {"status": "proposed", "block": b.to_dict()}

    @app.post("/receive_block")
    def receive_block(body: dict = Body(...)):
        """Validate (spec section D) and append a block from a peer."""
        try:
            b = Block.from_dict(body)
        except ValueError as e:
            raise HTTPException(400, str(e))
        with lock:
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
                    "recorded_at": tx["timestamp"], "chain_valid": chain_ok}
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
                         "message": f"verified, unaltered since {tx['timestamp']}"}

    def _respond(code_body):
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=code_body[0], content=code_body[1])

    @app.post("/verify/{doc_id}")
    async def verify_document(doc_id: str, file: UploadFile = File(...), full: bool = False):
        h = hashlib.sha256(await file.read()).hexdigest()
        return _respond(_verdict(doc_id, h, full))

    @app.get("/verify/{doc_id}")
    def lookup(doc_id: str, full: bool = False):
        """Ledger record and chain validity for ``doc_id`` without a document."""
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


def main() -> None:
    p = argparse.ArgumentParser(description="pqchain single-node API")
    p.add_argument("--db", default="ledger.db")
    p.add_argument("--keyfile", default="node-keys.json")
    p.add_argument("--scheme", default=crypto_utils.DEFAULT_SCHEME, choices=crypto_utils.MLDSA_SCHEMES)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    a = p.parse_args()
    pk, sk = _load_or_create_keys(a.keyfile, a.scheme)
    import uvicorn
    uvicorn.run(create_app(a.db, pk, sk, scheme=a.scheme), host=a.host, port=a.port)


if __name__ == "__main__":
    main()
