# pqchain

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-node%20API-009688)
![Post-Quantum](https://img.shields.io/badge/signatures-ML--DSA%20(FIPS%20204)-purple)
![License](https://img.shields.io/badge/license-MIT-green)

A minimal **post-quantum blockchain for document integrity**. Every block is signed with
ML-DSA (NIST FIPS 204, a.k.a. Dilithium) instead of ECDSA. The ledger stores SHA-256 hashes of
documents (never the documents) and is tamper-evident. Consensus is Proof-of-Authority with an
authorised-proposer set. This is a learning/portfolio build, not novel research.

## Setup

Requires Python 3.11+.

```
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev,bench]"
```

### Signature backend
By default the pure-Python `dilithium-py` backend is used: no native dependencies, slower than C.
To use the reference C implementation instead, install the native
[liboqs](https://github.com/open-quantum-safe/liboqs) library (needs CMake and a C compiler), then
`pip install -e ".[oqs]"`. liboqs is picked automatically when importable; force a backend with
`PQCHAIN_BACKEND=purepy` or `oqs`. Details and why: [docs/ENV.md](docs/ENV.md).

## Use

All commands are run from the repository root with the virtualenv active.

```
python -m pqchain.crypto_utils          # self-test: ML-DSA-44/65/87 and ECDSA-P256
pytest -q                               # test suite (about 1-2 minutes on the pure-Python backend)
python scripts/demo_tamper.py           # tamper-detection demo (transcript example), exit code 0 = pass
python scripts/run_cluster.py           # 3-node round-robin PoA check on ports 8101-8103
python -m pqchain.benchmark             # writes results/ (about 2 minutes)
python -m pqchain.node --db ledger.db --keyfile node-keys.json --port 8000   # single-node API
```

`node-keys.json` (the node's private signing key) is created on first start; keep it private. API docs at
`http://127.0.0.1:8000/docs`. Example flow against a running node (`transcript.pdf` is any file you have):

```
curl -F file=@transcript.pdf -F doc_id=alice-2026 http://127.0.0.1:8000/submit
curl -X POST http://127.0.0.1:8000/propose
curl -F file=@transcript.pdf http://127.0.0.1:8000/verify/alice-2026     # "verified"
curl -F file=@altered.pdf    http://127.0.0.1:8000/verify/alice-2026     # "tampered"
curl -F file=@transcript.pdf http://127.0.0.1:8000/verify/unknown        # 404 "not found"
```

| Endpoint | Purpose |
|---|---|
| `POST /submit` (multipart `file`, `doc_id`, optional `metadata` JSON) | hash the document, queue a transaction (duplicate `doc_id` -> 409; `doc_id` is whitespace-stripped, case-sensitive) |
| `POST /propose` | build, sign and append a block from pending transactions, broadcast to peers |
| `POST /receive_block` (JSON block) | validate a peer's block and append it |
| `POST /receive_tx`, `POST /sync`, `GET /status` | cluster mode: tx gossip, catch-up from peers, height/turn |
| `POST /verify/{doc_id}` (multipart `file`) | compare the document with the ledger and re-check the containing block and links (`?full=true` re-verifies every signature) |
| `GET /verify/{doc_id}` | ledger record and chain validity, no document |
| `GET /chain?start=N` | blocks from index N |

## Layout

`src/pqchain/`: `crypto_utils.py` (signature schemes), `block.py` (block, canonical JSON, Merkle
root), `blockchain.py` (validation rules), `mempool.py`, `store.py` (append-only SQLite),
`node.py` (FastAPI). Design notes: header hash covers `{index, timestamp, prev_hash, merkle_root,
proposer_pubkey}`; the signature is over the raw block-hash bytes; the Merkle tree promotes odd
nodes instead of duplicating them.

## Report
Results, threat model, limits and related work: [docs/REPORT.md](docs/REPORT.md). Benchmark data: `results/`.
The write endpoints have no authentication; run the node on localhost only (the default).

## License

Released under the [MIT License](LICENSE).
