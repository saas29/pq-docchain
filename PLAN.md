# PLAN: Post-Quantum Blockchain for Document Integrity

Source: `spec/Post-Quantum Blockchain for Document Integrity.pdf` (6 pages, read in full). Author: Pam. Date: 2026-12-10.

## 1. Summary of the spec

1. Build a minimal Python blockchain that signs every block with ML-DSA (NIST post-quantum signature, a.k.a. Dilithium) instead of ECDSA.
2. It is a tamper-evident ledger of SHA-256 document hashes, not a currency. Documents themselves are never stored.
3. Seven components: Client, Mempool, Proposer, PQC crypto module, Validator(s), Ledger store (SQLite), Verification REST API.
4. Consensus is Proof-of-Authority, round-robin proposer. No mining, P2P networking, smart contracts or tokens.
5. Main deliverable: benchmark of ML-DSA-44/-65/-87 vs ECDSA-P256 (keygen/sign/verify time, key and signature size, ledger growth, block validation time) with table and chart, plus a tamper-detection demo and a short report. Framed as a learning/portfolio build, not novel research. Suggested angle: a narrow use case such as academic transcript verification.

## 2. Tech stack

| Layer | Choice | Reason |
|---|---|---|
| Language | Python 3.11+ | Spec; fast to iterate. |
| PQC signatures | `liboqs-python` (primary) behind a `SignatureScheme` interface | Spec choice; reference ML-DSA. Needs the native liboqs C library, which is painful on Windows (sasha's machine). |
| PQC fallback | `dilithium-py` (pure-Python ML-DSA, FIPS 204) as second backend | Zero native deps, so the project runs anywhere. Slower, so benchmark numbers must be labelled by backend. Dwight verifies in step 1 which backend installs. |
| Classical baseline | `cryptography` (ECDSA-P256) | Spec. |
| Hashing | `hashlib` SHA-256 | Spec. |
| Node API | FastAPI + uvicorn | Spec allows Flask or FastAPI; FastAPI gives typed models and free `/docs` for the demo. (Flask is fine if the human prefers it.) |
| Storage | SQLite (`sqlite3`) | Spec. Append-only table, no ORM. |
| Tests | pytest | Spec. |
| Plots | matplotlib | Spec. |
| Packaging | `pyproject.toml`, `src/pqchain/` layout, README, no machine paths | Spec constraint: GitHub-clonable. |

Default security level: ML-DSA-65. Use the algorithm-name strings `ML-DSA-44/65/87` (liboqs 0.10+ naming); the adapter hides naming differences.

Note: the spec's build prompt says "stop and wait after each file". That is for a human-in-the-loop session. Here each step below is the unit, and Angela's check replaces the human run-and-report.

## 3. Steps

Repo location: `C:/Users/sasha/HarnessAgents/hive/projects/pq-docchain/` (code under `src/pqchain/`, tests under `tests/`). Dwight owns all edits; Angela never edits code.

### MVP (phases 1–3 of the spec)

| # | Owner | Deliverable | Done-check |
|---|---|---|---|
| 0 | Dwight | Environment probe + scaffold: `pyproject.toml`, venv, try `pip install liboqs-python` (and building liboqs); else `dilithium-py`. Write result to `docs/ENV.md`. | `python -c` signs and verifies one ML-DSA-65 message on this machine; `ENV.md` states which backend is used and why. |
| 1 | Dwight | `crypto_utils.py`: `SignatureScheme` interface; backends `OqsBackend`, `PurePyBackend`, `EcdsaBackend`; `generate_keypair() / sign() / verify()` for ML-DSA-44/65/87 and ECDSA-P256; `__main__` self-test. | Self-test passes for all four schemes; verify returns False on a flipped bit in message or signature. |
| 2 | Dwight | `block.py`: `Block`, `merkle_root()`, canonical serialization (fixed-order JSON or length-prefixed bytes), `compute_hash/to_dict/from_dict`. | Round trip `from_dict(to_dict(b))` equals `b`; same input gives same hash; merkle handles 0, 1, odd and even leaf counts. |
| 3 | Dwight | `blockchain.py`: genesis, `add_block()` (runs the 6 validation checks from spec section D), `validate_chain()`, `find_document(doc_id)`, PoA authorised-proposer set. | Local chain of N=20 blocks validates end to end. |
| 4 | Dwight | `mempool.py` (`add_transaction`, `get_pending`) and `store.py` (SQLite append-only ledger, reload chain on start). | Restart process, chain reloads and still validates; duplicate `doc_id` policy enforced (see Q3). |
| 5 | Dwight | `node.py` (FastAPI): `POST /submit`, `POST /propose`, `POST /receive_block`, `GET`/`POST /verify/{doc_id}`, `GET /chain`. | Manual curl flow: submit, propose, verify gives "verified"; unknown id gives "not found". |
| 6 | Angela | `tests/` suite (pytest): hash determinism, sign/verify valid and invalid, tampered document detected, forged block rejected (bad sig, bad prev_hash, bad merkle, unauthorised proposer), chain tamper after the fact detected. Angela writes a test spec and files findings; Dwight commits test code if Angela may not edit code (see Q6). | `pytest -q` green; mutation check: each of the 6 validation rules, when disabled, makes at least one test fail. |
| 7 | Angela | MVP review against the spec checklist (sections A–E) and a security read: canonicalisation ambiguity, signature over hash vs header, replay of blocks, timestamp sanity. | Written review in `docs/REVIEW-mvp.md`; no open "blocker" findings. MVP = done. |

### After MVP

| # | Owner | Deliverable | Done-check |
|---|---|---|---|
| 8 | Dwight | Multi-node PoA: 3 fixed nodes (config file of peer URLs and authorised pubkeys), round-robin by `height % n`, broadcast via `/receive_block`, catch-up sync (`GET /chain?from=`). Script `scripts/run_cluster.py`. | Start 3 nodes; submit to any; all three converge to same tip hash; a block from the wrong proposer is rejected by every node. |
| 9 | Angela | Multi-node tests (in-process `TestClient`s, no real ports) plus review of fork and out-of-turn cases. | Tests green; review note in `docs/REVIEW-multinode.md`. |
| 10 | Dwight | `benchmark.py` per spec F: ML-DSA-44/65/87 + ECDSA-P256; N≥100 trials for keygen/sign/verify; pk and sig sizes; chain of M blocks (default M=200) for ledger growth and avg validation time; CSV + table + matplotlib charts; records backend, CPU, Python version in output. | `python -m pqchain.benchmark` produces `results/bench.csv` and PNGs in under 10 min. |
| 11 | Angela | Benchmark review: timing method (`perf_counter`, warm-up, no I/O inside the timer), sizes match FIPS 204 (pk 1312/1952/2592 B, sig 2420/3309/4627 B) and ECDSA, stats sane. | Review note; sizes assert-checked in a test. |
| 12 | Dwight | Tamper demo `scripts/demo_tamper.py` (submit doc, verify OK, alter one byte, verify fails; also edit the SQLite file directly and show chain validation fails). Chosen narrow use case: transcript verification (see Q2). | Script prints clear PASS/FAIL narrative; exits 0. |
| 13 | Dwight + Oscar (optional) | Report `docs/REPORT.md` with results, threat model, honest-framing section. Oscar contributes a 1-page related-work note only if the human wants the report to cite prior PQC-blockchain work (spec says published work exists). Ask god before using Oscar. | Report cites the benchmark tables and charts from step 10. |
| 14 | Angela | Final review: clean-clone test (fresh venv, README steps only), full pytest, demo run. | Clean clone works; `docs/REVIEW-final.md` signed off. |

Extras (only if human asks): web upload form, Docker compose for the cluster, hybrid signature (ECDSA + ML-DSA), SLH-DSA comparison.

## 4. Assumptions (report is silent; defaults chosen, no human input needed)

1. **liboqs on Windows:** try `liboqs-python` first; if it will not install or build, use pure-Python `dilithium-py` automatically. Every benchmark result is labelled with the backend used.
2. **Use case:** generic document integrity core. The demo and report use the academic-transcript scenario as the example (the report suggests it as the angle).
3. **Duplicate `doc_id`:** reject the second submission. Versioning is an extra.
4. **API framework:** FastAPI (the report allows Flask or FastAPI).
5. **Scope:** build the whole report (phases 1-6, steps 0-14). Review gate after the MVP (step 7) is a check, not a stop.
6. **Tests:** Angela writes files under `tests/` only and never touches `src/`. Dwight fixes any code defects she reports.
7. **Report:** markdown at `docs/REPORT.md`. Repo is GitHub-clonable (no machine paths); licence MIT; no publishing is done.
8. **Nodes:** 3 fixed nodes, round-robin by `height % n`, config in a JSON file; no peer discovery.
9. **Defaults:** ML-DSA-65 for the chain; benchmark N=100 trials, chain M=200 blocks; `max_tx_per_block=10`; timestamps are UTC ISO-8601 strings, accepted if within 5 minutes of the validator clock and not before the previous block.
10. **Oscar:** only step 13 related-work note (1 page, published PQC-blockchain work, no new claims). Starts any time; no dependency on code.

## 5. Dispatch order (for god, since all steps go out at once)

Steps depend on each other; agents should start what is unblocked and wait on the rest.
- Start now, in parallel: step 0 (Dwight), Oscar's note (step 13 part), Angela's test spec drafting for step 6 from spec section D (she can write tests against the interfaces in section 3 of this plan).
- Strictly sequential for Dwight: 0 -> 1 -> 2 -> 3 -> 4 -> 5, then 8, 10, 12, 13, in that order (8, 10 and 12 only need steps 1-5, so Angela can review each as it lands).
- Angela's reviews 7, 9, 11, 14 each start when the matching Dwight step is reported done.
