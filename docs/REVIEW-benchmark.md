# Benchmark + tamper demo review (PLAN steps 11, 12) – Angela, 2026-12-10

Reviewed commits 01795ab (benchmark), e118cec (demo), report numbers in `docs/REPORT.md`. Tests: `tests/test_benchmark.py` (15 pass).

## Benchmark: PASS
- Timing method OK: `time.perf_counter`, 3 untimed warm-ups, nothing but the call inside the timer, N=100 trials, mean + population stdev, backend labelled in CSV/table/chart subtitle. Chain part: M=200 one-tx blocks, building (signing, appending) is outside the timer; validation timed as one `validate_chain()` over all blocks divided by M. Test asserts `perf_counter` is used.
- Sizes match FIPS 204: pk 1312/1952/2592, sig 2420/3309/4627 (asserted live and against the committed CSV). ECDSA-P256: pk 65 (uncompressed point), sig 72 B in the CSV.
- Stats sane: ledger growth orders ECDSA < 44 < 65 < 87; block validation ≈ one verify (asserted within 0.5x-2.5x). Report ratios recomputed and correct (sig 34-64x, pk 20-40x, verify ~110-250x, block ~14x).
- Report is honest about the pure-Python backend and that the time gap is not like-for-like.

Minor (none blocking):
1. ECDSA signature size is a single sample (72 B). DER (r,s) length varies 70-72 B per signature; record mean/range or say "up to 72 B".
2. Single run per scheme, one key per scheme for the chain part, sign stdev 27-74 ms (rejection sampling). Medians/percentiles would be more robust than mean ± stdev for sign. Report text already says "orders of magnitude".
3. `cpu` field is `platform.processor()` ("Intel64 Family 6 Model 154...") – not a marketing name; fine.
4. REPORT.md line 56 says "a repeat run moved ML-DSA-65 sign by a few ms"; only one run is committed in results/, so I could not verify that claim. Commit the second run or drop the sentence.
5. `ledger_db_bytes` is page-granular (documented in bench.md).
6. GC not disabled during timing; no visible effect at these durations.

## Tamper demo: PASS
`python scripts/demo_tamper.py` exits 0 (checked exit code) and prints PASS for: genuine verifies; one-byte change (3.70 -> 3.90, exactly 1 byte changed) detected; direct SQLite edit detected (reload `validate_chain()` False); edit that repairs Merkle root and block hash still detected because the signature check fails (links intact True, full validation False). Claims in the output hold.

Caveat: the demo re-implements the `verify` logic locally instead of calling the node's `/verify` endpoint, so it proves the chain logic, not the HTTP route. Acceptable; the API route is covered by `tests/test_api.py`.
