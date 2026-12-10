# MVP review (PLAN step 7) – Angela, 2026-12-10

Reviewed commits 0–5 (HEAD f0a1c1d), backend dilithium-py. Method: reran suite, mutation check, read all of `src/pqchain`, probed the API with crafted input.

**Final verdict (updated after fixes, commit 8d8d1f5): PASS. MVP done.** F1 and F2 fixed; xfail markers removed and all four repros pass. Full suite now 149 passed, 1 skipped, 3 xfailed (the xfails are the open multi-node findings M1-M3, see REVIEW-multinode.md). Original verdict was FAIL on F1; F3-F6 remain as documented limits (F3/F4 go to the report threat model, F5/F6 decided by god).

## Results
- Suite: 125 passed, 1 skipped (matches Dwight), plus `tests/test_review_findings.py` (1 pass, 4 expected-fail repros of F1/F2). Run takes ~75 s (pure-Python ML-DSA).
- Mutation check (throwaway copy of src, one rule disabled at a time): rules 1, 2, 3, 4, 5, 6 and the extra rules duplicate-doc_id, clock-skew, max_tx, index were each **killed** by at least one test. Timestamp-not-before-previous **survived**: the clock-skew check fired first and masked it. Fixed by a new isolating test (`test_timestamp_before_prev_rejected_even_without_clock_check`). Note rule 1 is killed by only one test (`test_tamper_tx_and_fix_merkle_still_detected`); the direct `test_rule1_*` tests pass without it because rule 2 (signature over the hash) also fails. Rule 1 is defence in depth, not redundant, but is weakly pinned.
- Spec checklist: A–E implemented as written. D1–D6 all present; E re-checks the containing block and links (`?full=true` re-verifies every signature). Not yet covered by the MVP (later steps): multi-node F-benchmark.

## Findings
### F1 BLOCKER – one request permanently bricks the node (metadata with NaN)
- What: `/submit` accepts `metadata` containing `NaN` (Python's `json.loads` allows it). The tx is hashed with `allow_nan`, committed to a block, then `json` response rendering raises `ValueError: Out of range float values are not JSON compliant`.
- Repro: `POST /submit` file=any, doc_id=n, metadata=`{"a":NaN}` -> 500. `POST /propose` -> 500 (block is appended and stored). `GET /chain` -> 500, also after restart. Peers cannot sync from this node; `/chain` stays dead because the poisoned block is on the append-only ledger.
- Expected: 400 at submit. Fix: reject non-finite floats at parse time (`json.loads(..., parse_constant=...)` raising) and set `allow_nan=False` in `canonical_json`; also validate metadata in `Mempool.add_transaction` and in `_check_txs` so a peer cannot inject it via `/receive_tx` or `/receive_block`.
- Test: `test_f1_nan_metadata_does_not_brick_node` (xfail until fixed).

### F2 MEDIUM – transaction timestamp is unvalidated and attacker-controlled via `/receive_tx`
- What: `/receive_tx` (no auth) takes `timestamp` verbatim, any JSON type. `_check_txs` does not validate it. `verify` then reports "verified, unaltered since {timestamp}" from that value, not from the block time.
- Repro: `POST /receive_tx {"doc_id":"x","hash":"aa..","metadata":{},"timestamp":"1999-01-01T00:00:00+00:00"}`, `POST /propose`, `GET /verify/x` -> `recorded_at` 1999 (also accepted: `"not a date"`, `{"a":1}`).
- Impact: backdating defeats the project's core claim ("existed at a given time"). Even honest `/submit` timestamps are node-clock, so the trustworthy time is the block timestamp (bounded by clock skew).
- Expected: validate tx timestamp as ISO-8601 string within skew of block time, or report block timestamp in the verdict message and treat the tx one as informational. Test: `test_f2_*` (xfail).

### F3 MEDIUM – write endpoints unauthenticated
- `/submit`, `/receive_tx`, `/propose` have no auth/rate/size limits. Anyone reaching the port can squat any `doc_id` (first wins, duplicates rejected), force blocks, or send large bodies (5 MB metadata is rejected 400, 1 MB not tested; no explicit limit found). Acceptable for a local demo; document it in README/report threat model, or bind to 127.0.0.1 (the default CLI already does).

### F4 LOW – tail truncation undetected
- Deleting the last row(s) of `ledger.db` yields a shorter, fully valid chain; the node restarts happily and `verify` for the lost doc returns 404. Inherent to a single-node hash chain with no external anchor. Repro: `DELETE FROM blocks WHERE idx=(SELECT MAX(idx) FROM blocks)`; restart. Mention in threat model (a multi-node cluster or periodically published tip hash fixes it).

### F5 LOW – doc_id is not normalised
- `Q1`, `q1`, `q1 ` (trailing space), and `..%2f` are all distinct, accepted ids. Fine for correctness; mention for homoglyph/squatting risk in the report.

### F6 INFO – design notes checked and OK
- Canonical JSON with sorted keys + ASCII escapes; named fields, so no concatenation ambiguity. Merkle leaf/node domain separation (0x00/0x01) and odd-node promotion: `[a,b,c]` vs `[a,b,c,c]` differ (tested).
- Signature covers the block hash, which commits to index, timestamp, prev_hash, merkle_root, proposer key. Replay of an accepted block rejected (index/prev_hash). Timestamp rules enforced; clock skew only on live blocks, so syncing old blocks cannot be rejected for age, but also means a signed far-future block from an authorised key would pass via `/sync` (`check_clock=False`) and freeze later honest blocks. Needs a compromised authorised key; note only.
- `validate_chain` uses the *current* authorised set for all heights; adding/removing authorised keys later (multi-node step) will retroactively invalidate or legitimise old blocks. Decide key-rotation policy before step 8 relies on it.
- Fast `verify` path validates links for the whole chain but signatures only for the containing block; documented, `?full=true` for all.
- Tests were run against dilithium-py only; the liboqs backend is untested here.
