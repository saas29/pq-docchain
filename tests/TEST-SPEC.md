# Test spec (PLAN step 6) – Angela

Run: `pip install -e .[test]` (pytest, httpx, fastapi) then `pytest -q` from repo root.

## Coverage map
| File | Covers |
|---|---|
| test_crypto.py | sign/verify valid + invalid (msg bit, sig bit, wrong key, garbage, truncated, cross-scheme), FIPS 204 sizes, SHA-256 vector, all 4 schemes |
| test_block.py | hash determinism, round trip, each header field in hash, sig excluded from hash, merkle 0..8 leaves, order, odd-leaf duplicate ambiguity, tx-field coverage, key-order independence |
| test_chain_validation.py | spec D rules 1-6 (one test each, named `test_ruleN_*`), 20-block chain, find_document, tamper-after-accept (edit, edit+rehash, edit+resign, remove, swap, auth set change) |
| test_security.py | replay, index, dup doc_id (policy Q3), timestamp rules (assumption 9), signature binds header, concatenation/unicode ambiguity, empty auth set, max_tx |
| test_mempool_store.py | mempool FIFO/limit/dup, SQLite reload + continue, direct DB edit detected, append-only |
| test_api.py | submit→propose→verify, tampered doc, unknown id, duplicate, bad/forged receive_block |

## Mutation check (step 6 done-check, run in part b)
Disable each rule in `blockchain.add_block` in a throwaway copy of src (never in the repo), run pytest, expect ≥1 failure:
rule1 hash recompute · rule2 signature verify · rule3 prev_hash · rule4 merkle · rule5 authorised proposer · rule6 append-on-fail.
Targets: `-k rule1` … `-k rule5`; rule6 = `test_rule6_*`.

## Assumptions to reconcile (all live in tests/_adapter.py)
Written before src/ existed; if a name differs, change only the adapter.
1. `crypto_utils.generate_keypair(scheme)->(pk_bytes, sk_bytes)`, `sign(sk,msg,scheme)`, `verify(pk,msg,sig,scheme)->bool` (False, never raises, on bad input). Scheme strings `ML-DSA-44/65/87`, `ECDSA-P256`.
2. `block.Block(index,timestamp,prev_hash,merkle_root,transactions,proposer_pubkey[,block_hash,signature])`, attributes mutable, `compute_hash()`, `to_dict()` JSON-serialisable, `Block.from_dict`, `==`; `block.merkle_root(transactions)`.
3. Signature = Sign(sk, bytes.fromhex(block_hash)) (spec C.5). If Dwight signs the UTF-8 hex string, change `_hash_msg`.
4. `blockchain.Blockchain(authorized=[pk,...])`; `.chain` list with deterministic genesis at [0]; `add_block(b)` returns bool or raises ValueError (or `InvalidBlockError`); `validate_chain()` bool or raises; `find_document(id)` -> hash hex or None; `.authorized` mutable.
5. Transactions are dicts `{doc_id, hash, timestamp, metadata}`.
6. `mempool.Mempool().add_transaction(doc_hash, doc_id, metadata)`, `get_pending(max_n)`; duplicate doc_id raises.
7. `store.load_chain(path, authorized=)` or `Blockchain(store=Store(path))`.
8. `node.create_app(db_path, public_key, private_key, authorized)`; `POST /submit` multipart `file`+`doc_id`; `POST /verify/{id}` multipart `file`; `GET /chain`.
9. Policies from PLAN §4: duplicate doc_id rejected, ±5 min clock skew, ts ≥ previous, max_tx_per_block=10.

Tests that go beyond the literal spec (security read, may be argued as policy): odd-leaf merkle ambiguity, empty block, max_tx, `.authorized` change invalidating chain, Unicode ids. Failures there = findings of varying severity, not automatically defects.
