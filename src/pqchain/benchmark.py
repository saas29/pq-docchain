"""Benchmark ML-DSA-44/65/87 against ECDSA-P256 (spec section F).

    python -m pqchain.benchmark [--trials 100] [--blocks 200] [--out results]

Per scheme: mean/stdev keygen, sign, verify time over N trials (``time.perf_counter``, a few
untimed warm-up calls first, no I/O inside any timed region), public-key and signature size,
then a chain of M blocks to measure ledger growth and average block-validation time.
Outputs ``bench.csv``, ``bench.md`` (table), ``bench_meta.json`` and PNG charts. Every result
is labelled with the backend that produced it (e.g. dilithium-py is pure Python and far slower
than liboqs, so absolute ML-DSA numbers are NOT comparable with C implementations).
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import platform
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone

from . import crypto_utils
from .block import Block, canonical_json, merkle_root
from .blockchain import Blockchain
from .store import Store

SCHEMES = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ECDSA-P256"]
MSG = b"\x5a" * 32  # a block hash is 32 bytes
WARMUP = 3


def _time_calls(fn, n):
    out = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t0)
    return out


def bench_primitives(scheme: str, n: int) -> dict:
    for _ in range(WARMUP):  # warm-up: imports, caches
        pk, sk = crypto_utils.generate_keypair(scheme)
        crypto_utils.verify(pk, MSG, crypto_utils.sign(sk, MSG, scheme), scheme)
    keygen = _time_calls(lambda: crypto_utils.generate_keypair(scheme), n)
    pk, sk = crypto_utils.generate_keypair(scheme)
    sign = _time_calls(lambda: crypto_utils.sign(sk, MSG, scheme), n)
    sig = crypto_utils.sign(sk, MSG, scheme)
    verify = _time_calls(lambda: crypto_utils.verify(pk, MSG, sig, scheme), n)
    assert crypto_utils.verify(pk, MSG, sig, scheme)
    ms = lambda xs: (1000 * statistics.fmean(xs), 1000 * statistics.pstdev(xs))
    if scheme == crypto_utils.ECDSA_SCHEME:  # DER (r,s) length varies per signature: sample it (untimed)
        sizes = [len(crypto_utils.sign(sk, MSG, scheme)) for _ in range(n)]
    else:
        sizes = [len(sig)]
    row = {"scheme": scheme, "backend": crypto_utils.backend_name(scheme), "trials": n,
           "pk_bytes": len(pk), "sig_bytes": max(sizes), "sig_bytes_min": min(sizes)}
    for name, xs in (("keygen", keygen), ("sign", sign), ("verify", verify)):
        row[f"{name}_ms_mean"], row[f"{name}_ms_std"] = ms(xs)
        row[f"{name}_ms_median"] = 1000 * statistics.median(xs)
        row[f"{name}_ms_p95"] = 1000 * sorted(xs)[min(len(xs) - 1, math.ceil(0.95 * len(xs)) - 1)]
    return row


def bench_chain(scheme: str, m: int) -> dict:
    """Build M one-transaction blocks, measure on-disk and serialized ledger growth and avg validation."""
    pk, sk = crypto_utils.generate_keypair(scheme)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.db")
        store = Store(path)
        chain = Blockchain(authorized=[pk], scheme=scheme, store=store)
        genesis_bytes = os.path.getsize(path)
        for i in range(m):  # building (signing, appending) is not part of the validation timing
            tip = chain.tip
            txs = [{"doc_id": f"doc-{i}", "hash": f"{i:064x}", "timestamp": datetime.now(timezone.utc).isoformat(),
                    "metadata": {}}]
            b = Block(tip.index + 1, datetime.now(timezone.utc).isoformat(), tip.block_hash,
                      merkle_root(txs), txs, pk)
            b.block_hash = b.compute_hash()
            b.signature = crypto_utils.sign(sk, bytes.fromhex(b.block_hash), scheme)
            chain.add_block(b)
        store.close()
        db_bytes = os.path.getsize(path)
        json_bytes = sum(len(canonical_json(b.to_dict())) for b in chain.chain)
        # time full validation of every block (hash, signature, link, merkle, authorisation)
        t0 = time.perf_counter()
        ok = chain.validate_chain()
        total = time.perf_counter() - t0
        assert ok
    return {"blocks": m, "ledger_json_bytes": json_bytes, "ledger_db_bytes": db_bytes - genesis_bytes,
            "bytes_per_block": json_bytes / m, "db_bytes_per_block": (db_bytes - genesis_bytes) / m, "block_validation_ms_avg": 1000 * total / m}


def write_outputs(rows: list[dict], meta: dict, out: str) -> None:
    os.makedirs(out, exist_ok=True)
    cols = list(rows[0].keys())
    with open(os.path.join(out, "bench.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    json.dump(meta, open(os.path.join(out, "bench_meta.json"), "w"), indent=2)
    head = ("| Scheme | Backend | keygen ms | sign ms mean ± sd | sign median | sign p95 | "
            "verify ms mean ± sd | verify median | verify p95 | pk B | sig B | ledger B/block | block validation ms |")
    lines = [head, "|" + "---|" * 13]
    for r in rows:
        sig = f"{r['sig_bytes']}" if r["sig_bytes_min"] == r["sig_bytes"] else f"{r['sig_bytes_min']}-{r['sig_bytes']}"
        lines.append(f"| {r['scheme']} | {r['backend']} | {r['keygen_ms_mean']:.2f} ± {r['keygen_ms_std']:.2f} | "
                     f"{r['sign_ms_mean']:.2f} ± {r['sign_ms_std']:.2f} | {r['sign_ms_median']:.2f} | {r['sign_ms_p95']:.2f} | "
                     f"{r['verify_ms_mean']:.2f} ± {r['verify_ms_std']:.2f} | {r['verify_ms_median']:.2f} | {r['verify_ms_p95']:.2f} | "
                     f"{r['pk_bytes']} | {sig} | {r['bytes_per_block']:.0f} | {r['block_validation_ms_avg']:.2f} |")
    note = (f"\nN={meta['trials']} trials per primitive, M={meta['blocks']} blocks (1 tx each). "
            f"Python {meta['python']}, {meta['cpu']}. Times are mean ± population stdev, median and 95th percentile. ECDSA signature length varies (DER), shown as a range over N signatures. "
            f"Ledger B/block = canonical-JSON size of each stored block (total / M); the CSV also has "
            f"the SQLite file growth, which is page-granular.\n")
    open(os.path.join(out, "bench.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n" + note)
    plot(rows, meta, out)


def plot(rows, meta, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    names = [r["scheme"] for r in rows]
    colors = ["#4c78a8" if n.startswith("ML") else "#e45756" for n in names]
    sub = f"backend: {rows[0]['backend']} for ML-DSA, cryptography for ECDSA | N={meta['trials']}, M={meta['blocks']}"

    fig, ax = plt.subplots(figsize=(8, 4.5))
    w = 0.26
    for k, (key, lab) in enumerate((("keygen", "keygen"), ("sign", "sign"), ("verify", "verify"))):
        xs = [i + (k - 1) * w for i in range(len(rows))]
        ax.bar(xs, [r[f"{key}_ms_mean"] for r in rows], w, yerr=[r[f"{key}_ms_std"] for r in rows],
               label=lab, capsize=2)
    ax.set_xticks(range(len(rows)), names)
    ax.set_yscale("log")
    ax.set_ylabel("time per operation (ms, log scale)")
    ax.set_title("Operation time vs scheme\n" + sub, fontsize=9)
    ax.legend()
    fig.tight_layout(); fig.savefig(os.path.join(out, "time_vs_scheme.png"), dpi=150); plt.close(fig)

    fig, axs = plt.subplots(1, 2, figsize=(9, 4))
    for ax, key, title in ((axs[0], "pk_bytes", "Public key size (bytes)"), (axs[1], "sig_bytes", "Signature size (bytes)")):
        bars = ax.bar(names, [r[key] for r in rows], color=colors)
        ax.bar_label(bars, fontsize=8)
        ax.set_title(title); ax.set_yscale("log"); ax.tick_params(axis="x", labelsize=8)
    fig.suptitle("Key and signature sizes (log scale)", fontsize=10)
    fig.tight_layout(); fig.savefig(os.path.join(out, "sizes_vs_scheme.png"), dpi=150); plt.close(fig)

    fig, axs = plt.subplots(1, 2, figsize=(9, 4))
    for ax, key, title in ((axs[0], "bytes_per_block", "Ledger growth (bytes / block)"),
                           (axs[1], "block_validation_ms_avg", "Avg block validation (ms)")):
        bars = ax.bar(names, [r[key] for r in rows], color=colors)
        ax.bar_label(bars, fmt="%.0f" if key.startswith("bytes") else "%.1f", fontsize=8)
        ax.set_title(title); ax.tick_params(axis="x", labelsize=8)
    fig.suptitle(f"Chain of {meta['blocks']} blocks\n{sub}", fontsize=9)
    fig.tight_layout(); fig.savefig(os.path.join(out, "chain_vs_scheme.png"), dpi=150); plt.close(fig)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--trials", type=int, default=100)
    ap.add_argument("--blocks", type=int, default=200)
    ap.add_argument("--out", default="results")
    a = ap.parse_args(argv)
    rows = []
    for s in SCHEMES:
        t0 = time.perf_counter()
        r = bench_primitives(s, a.trials)
        r.update(bench_chain(s, a.blocks))
        rows.append(r)
        print(f"{s:11s} [{r['backend']}] keygen {r['keygen_ms_mean']:.2f} ms  sign {r['sign_ms_mean']:.2f} ms  "
              f"verify {r['verify_ms_mean']:.2f} ms  pk {r['pk_bytes']} B  sig {r['sig_bytes']} B  "
              f"{r['bytes_per_block']:.0f} B/block  validate {r['block_validation_ms_avg']:.2f} ms/block  "
              f"({time.perf_counter() - t0:.0f}s)", flush=True)
    meta = {"trials": a.trials, "blocks": a.blocks, "python": platform.python_version(),
            "cpu": platform.processor() or platform.machine(), "os": platform.platform(),
            "backends": {s: crypto_utils.backend_name(s) for s in SCHEMES},
            "date": datetime.now(timezone.utc).isoformat()}
    write_outputs(rows, meta, a.out)
    print(f"wrote {a.out}/bench.csv, bench.md, bench_meta.json and 3 PNG charts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
