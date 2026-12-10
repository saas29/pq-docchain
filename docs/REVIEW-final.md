# Final review (PLAN step 14) – Angela, 2026-12-10

Commit reviewed: 4c81934 ("Report review nits"). Method: `git clone` into a scratch folder, fresh venv, only the README steps, nothing from the working tree.

**Verdict: PASS. Signed off.** No open blocker or medium findings.

## Clean-clone results
| README step | Result |
|---|---|
| `pip install -e ".[dev,bench]"` | OK (Python 3.11.9, Windows 11) |
| `python -m pqchain.crypto_utils` | self-test OK, all 4 schemes, sizes as FIPS 204 |
| `pytest -q` | **167 passed, 1 skipped, 1 xfailed** in 80 s (matches Dwight). xfail = M3 (documented liveness limit). Skip = needs node internals, covered elsewhere |
| `python scripts/demo_tamper.py` | exit 0, "DEMO PASS" (5/5 checks) |
| `python scripts/run_cluster.py` | exit 0, "CLUSTER CHECK: PASS" (converge, verify on 3 nodes, wrong-proposer block rejected by all) |
| `python -m pqchain.benchmark` (full, N=100, M=200) | ~2 min as stated; sizes identical to committed `results/`; timings differ ~2x from committed run (machine was loaded by other jobs): consistent with the report's "treat as orders of magnitude" |
| single-node curl flow from README | submit 202, propose, verify = "verified", altered file = tampered (output checked), unknown id = 404 "not found", `/docs` 200 |

## Earlier findings: status
F1 NaN metadata, F2 tx timestamp: fixed, tests pass (no xfail left). F5 doc_id: stripped, documented. M1 deadlock, M2 stale proposer: fixed, tests pass (M2 behaviour = sync before propose, per god's decision). F3, F4, M3, M4, F6: documented as limits in REPORT section 5 (no auth, tail truncation, round-robin stall, no fork healing, current authorised set). M3 remains an `xfail` by design.

## Report vs spec (A–F, deliverables)
- A–E implemented as specified; spec deviations are stated: FastAPI instead of Flask (allowed), pure-Python backend (liboqs untested, stated everywhere), extra rules (dup doc_id, tx limit, timestamps).
- F benchmark: 44/65/87 + ECDSA-P256, keygen/sign/verify time over N=100, pk/sig sizes, M=200 chain ledger growth and block validation, table and 3 charts. Numbers in REPORT match `results/`. Recomputed ratios correct: signature 34-66x, public key 20-40x, ledger 10-19x per block, verify ~65-190x.
- Honest framing and related work present; threat model is accurate to what I found in review. Previous nits (ECDSA sig range, median/p95, unverifiable "repeat run" sentence) fixed.

## Remaining minor notes (non-blocking)
1. README says pytest takes "1-2 minutes"; measured 80 s. Fine.
2. Timing varies ~2x between runs on this machine; ratios (65x-190x verify) are therefore indicative only. The report already says so; consider adding the range seen across runs.
3. liboqs backend never exercised by any test here (`OqsBackend` is untested code); README/REPORT say so.
4. `demo_tamper.py` reimplements verify rather than calling `/verify`; API route covered by `tests/test_api.py`.
