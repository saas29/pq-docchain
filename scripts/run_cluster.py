"""Start a 3-node round-robin PoA cluster on localhost and prove it works.

    python scripts/run_cluster.py            # start, exercise, check, stop; exit 0 on success
    python scripts/run_cluster.py --keep     # leave the nodes running afterwards (Ctrl+C to stop)

Checks: (1) submit to any node, the node whose turn it is proposes, and all three converge to
the same tip hash; (2) a correctly signed block from the wrong proposer is rejected by every node.
Nodes listen on 127.0.0.1:8101-8103; state lives in a temp directory (``--workdir`` to choose).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

import httpx

from pqchain import crypto_utils
from pqchain.block import Block, merkle_root

N, BASE_PORT = 3, 8101


def start_cluster(workdir: str, scheme: str = "ML-DSA-65"):
    nodes, keys = [], []
    for i in range(N):
        pk, sk = crypto_utils.generate_keypair(scheme)
        nid = f"node{i}"
        kf = os.path.join(workdir, f"{nid}-keys.json")
        json.dump({"scheme": scheme, "public_key": pk.hex(), "private_key": sk.hex()}, open(kf, "w"))
        nodes.append({"id": nid, "url": f"http://127.0.0.1:{BASE_PORT + i}", "public_key": pk.hex()})
        keys.append((pk, sk, kf))
    cfg = os.path.join(workdir, "cluster.json")
    json.dump({"scheme": scheme, "nodes": nodes}, open(cfg, "w"), indent=2)
    procs = []
    for i, n in enumerate(nodes):
        procs.append(subprocess.Popen(
            [sys.executable, "-m", "pqchain.node", "--config", cfg, "--node-id", n["id"],
             "--db", os.path.join(workdir, f"{n['id']}.db"), "--keyfile", keys[i][2],
             "--port", str(BASE_PORT + i)]))
    return nodes, keys, procs


def wait_ready(nodes, timeout=60):
    t0 = time.time()
    for n in nodes:
        while True:
            try:
                if httpx.get(n["url"] + "/status", timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if time.time() - t0 > timeout:
                raise SystemExit(f"{n['id']} did not start")
            time.sleep(0.3)


def status(n):
    return httpx.get(n["url"] + "/status", timeout=30).json()


def tips(nodes):
    return [status(n)["tip"] for n in nodes]


def propose_on_turn(nodes):
    for n in nodes:
        if status(n)["my_turn"]:
            r = httpx.post(n["url"] + "/propose", timeout=120)
            return n, r
    raise SystemExit("no node claims the turn")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--workdir")
    a = ap.parse_args()
    workdir = a.workdir or tempfile.mkdtemp(prefix="pqchain-cluster-")
    os.makedirs(workdir, exist_ok=True)
    print(f"workdir: {workdir}")
    nodes, keys, procs = start_cluster(workdir)
    ok = True
    try:
        wait_ready(nodes)
        print("3 nodes up:", ", ".join(n["url"] for n in nodes))

        for round_no, (doc_id, content, via) in enumerate(
                [("alice-2026", b"Transcript of Alice, GPA 3.9", 0),
                 ("bob-2026", b"Transcript of Bob, GPA 3.4", 2)], start=1):
            r = httpx.post(nodes[via]["url"] + "/submit", files={"file": ("t.txt", content)},
                           data={"doc_id": doc_id}, timeout=30)
            print(f"[{round_no}] submit {doc_id} via {nodes[via]['id']}: HTTP {r.status_code}")
            proposer, r = propose_on_turn(nodes)
            print(f"[{round_no}] {proposer['id']} proposed: HTTP {r.status_code}")
            t = tips(nodes)
            same = len(set(t)) == 1
            ok &= r.status_code == 200 and same
            print(f"[{round_no}] tips converge: {'PASS' if same else 'FAIL'} ({t[0][:16]}...)")
            for n in nodes:  # every node can verify from its own ledger
                v = httpx.post(n["url"] + f"/verify/{doc_id}", files={"file": ("t.txt", content)}, timeout=60).json()
                ok &= v["status"] == "verified"
            print(f"[{round_no}] verify on all nodes: {'PASS' if ok else 'FAIL'}")

        # forged: valid signature, authorised key, but not that key's turn
        st = status(nodes[0])
        height = st["height"]
        wrong = next(i for i in range(N) if (height % N) != i)
        pk, sk, _ = keys[wrong]
        tipnode = httpx.get(nodes[0]["url"] + "/chain", params={"start": height - 1}, timeout=30).json()["chain"][-1]
        b = Block(index=height, timestamp=datetime.now(timezone.utc).isoformat(), prev_hash=tipnode["block_hash"],
                  merkle_root=merkle_root([]), transactions=[], proposer_pubkey=pk)
        b.block_hash = b.compute_hash()
        b.signature = crypto_utils.sign(sk, bytes.fromhex(b.block_hash))
        for n in nodes:
            r = httpx.post(n["url"] + "/receive_block", json=b.to_dict(), timeout=60)
            rej = r.status_code == 400 and "turn" in r.text
            ok &= rej
            print(f"[3] wrong-proposer block (signed by node{wrong}, height {height}) -> {n['id']}: "
                  f"HTTP {r.status_code} {'PASS' if rej else 'FAIL'}")
        same = len(set(tips(nodes))) == 1
        ok &= same
        print(f"[3] tips still identical after forged block: {'PASS' if same else 'FAIL'}")
        print("CLUSTER CHECK:", "PASS" if ok else "FAIL")
        if a.keep and ok:
            print("nodes left running; Ctrl+C to stop")
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
