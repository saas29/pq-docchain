"""PLAN step 11: benchmark sanity + FIPS 204 size assertions."""
import csv
import inspect
import os
import pytest

bench = pytest.importorskip("pqchain.benchmark")

PK = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
SIG = {"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}
RESULTS = os.path.join(os.path.dirname(__file__), "..", "results", "bench.csv")


@pytest.fixture(scope="module")
def quick_rows():
    return {s: bench.bench_primitives(s, 3) for s in bench.SCHEMES}


@pytest.mark.parametrize("s", list(PK))
def test_mldsa_sizes_match_fips204(quick_rows, s):
    assert quick_rows[s]["pk_bytes"] == PK[s]
    assert quick_rows[s]["sig_bytes"] == SIG[s]


def test_ecdsa_p256_sizes(quick_rows):
    r = quick_rows["ECDSA-P256"]
    assert r["pk_bytes"] == 65             # uncompressed X9.62 point
    assert 68 <= r["sig_bytes"] <= 72      # DER-encoded (r,s): length varies per signature


def test_quick_rows_sane(quick_rows):
    for r in quick_rows.values():
        for k in ("keygen", "sign", "verify"):
            assert r[f"{k}_ms_mean"] > 0 and r[f"{k}_ms_std"] >= 0


def test_ecdsa_much_faster_than_pure_python_mldsa(quick_rows):
    assert quick_rows["ECDSA-P256"]["verify_ms_mean"] < quick_rows["ML-DSA-44"]["verify_ms_mean"]


def test_timing_uses_perf_counter_and_not_wall_clock():
    src = inspect.getsource(bench._time_calls)
    assert "perf_counter" in src and "time.time(" not in src


@pytest.mark.skipif(not os.path.exists(RESULTS), reason="results/bench.csv not generated")
class TestCommittedResults:
    @pytest.fixture(scope="class")
    def rows(self):
        return {r["scheme"]: r for r in csv.DictReader(open(RESULTS))}

    def test_all_schemes_present_and_labelled(self, rows):
        assert set(rows) == set(bench.SCHEMES)
        assert rows["ML-DSA-65"]["backend"] in ("dilithium-py", "liboqs")

    @pytest.mark.parametrize("s", list(PK))
    def test_committed_sizes_match_fips204(self, rows, s):
        assert int(rows[s]["pk_bytes"]) == PK[s] and int(rows[s]["sig_bytes"]) == SIG[s]

    def test_trials_and_blocks_meet_plan(self, rows):
        for r in rows.values():
            assert int(r["trials"]) >= 100 and int(r["blocks"]) >= 200

    def test_ledger_growth_orders_with_security_level(self, rows):
        g = [float(rows[s]["bytes_per_block"]) for s in ("ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")]
        assert g == sorted(g)

    def test_block_validation_dominated_by_one_verify(self, rows):
        # ML-DSA: millisecond-scale, so validation (one verify + hashing) tracks one verify.
        for s in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            v, bv = float(rows[s]["verify_ms_mean"]), float(rows[s]["block_validation_ms_avg"])
            assert 0.5 * v < bv < 2.5 * v, (s, v, bv)

    def test_ecdsa_block_validation_sub_millisecond_scale(self, rows):
        # Sub-ms timings are noise-dominated on a busy machine: use an absolute floor, not a ratio.
        r = rows["ECDSA-P256"]
        assert float(r["block_validation_ms_avg"]) < 5.0
        assert float(r["block_validation_ms_avg"]) < float(rows["ML-DSA-44"]["block_validation_ms_avg"])

    def test_sign_time_variance_reported_not_hidden(self, rows):
        # ML-DSA signing uses rejection sampling: stdev is large; make sure it is recorded
        assert float(rows["ML-DSA-65"]["sign_ms_std"]) > 0
