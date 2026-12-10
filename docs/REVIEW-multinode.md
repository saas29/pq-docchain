# Multi-node review (PLAN step 9) – Angela, 2026-12-10

Reviewed commit 5645da9 ("Step 8 fix") exported to a scratch dir (working tree has unrelated edits in progress). In-process cluster: 3 node apps wired through TestClients via the `http=` hook (`tests/_cluster.py`, no ports), plus the real `scripts/run_cluster.py`.

**Verdict: PASS for the Step 8 done-check, with 2 medium findings (M1, M2) and 1 design limit (M3, M4).** No security hole found in round-robin enforcement.

## Passed
- `scripts/run_cluster.py` exits 0 on a real 3-process cluster: submit to any node, turn node proposes, all tips converge, verify works on all three, a correctly signed block from the wrong proposer gets HTTP 400 from every node.
- `tests/test_multinode.py`: 19 passed, 3 expected-fail (below). Covers: 7 rounds rotating proposers, byte-identical chains, verify on every node, tx gossip + mempool clearing, out-of-turn propose (409) and out-of-turn forged block (400 on all nodes, chains untouched), unauthorised key, merkle tamper, idempotent replay ("already known"), same-index-different-block not mistaken for known (regression for the Step 8 fix: forged tx, zeroed signature, changed timestamp), down node catching up by `/sync`, malicious peer serving a forged block to `/sync`, restart from SQLite, duplicate doc_id race across nodes.
- Equivocation: a proposer signing two different blocks at one height and sending one to each peer makes the peers refuse each other's block and stay individually valid.

## Findings
### M1 MEDIUM – proposer broadcast can deadlock with a behind peer (hang up to the 30 s HTTP timeout)
- What: `/propose` holds the node lock while POSTing the block to peers. A peer that is behind handles `/receive_block` by calling `GET /chain` back on the proposer, which waits on the same lock.
- Repro (test `test_behind_peer_does_not_deadlock_proposer_broadcast`): node1 proposes block 1; node1 is down while node2 proposes block 2; node1 comes back; node0 proposes block 3. node0 is node1's first peer, so node1 calls node0 `/chain`, node0 is stuck in `/propose`. In-process there is no timeout so it hangs forever; in the real app each side has `httpx.Client(timeout=30)`, so I expect a ~30 s stall, then node1 falls through to node2 and converges (inferred from code, not timed on the real cluster).
- Expected: propose returns promptly. Fix: broadcast after releasing the lock (or in a background task), and/or make sync not need the proposer's lock.

### M2 MEDIUM – a node that missed a block cannot propose on its own turn until someone calls `/sync`
- What: `/propose` does not catch up first, so a stale node computes the wrong turn and answers 409 "not this node's turn". Only `receive_block` triggers catch-up.
- Repro (`test_behind_next_proposer_needs_no_manual_sync`): node2 unreachable while node1 proposes block 1; node2 returns; submit to node2; `POST /propose` on node2 -> 409. After `POST /sync` it works. Combined with the next point, one lost broadcast can stall the chain.
- Expected: sync before computing the turn in `/propose` (or on `/status`), or a background sync loop.

### M3 DESIGN LIMIT – chain stalls if the turn-node has no pending tx
- Repro (`test_chain_stalls_when_turn_node_has_no_pending_tx`): gossip to the node whose turn it is is lost; submit elsewhere. Other nodes get 409, the turn node answers "nothing to propose"; height never advances. Inherent to strict `height % n` with no empty blocks or skip. Document in report; mitigation = tx gossip retry or allowing empty blocks.

### M4 DESIGN LIMIT – no fork healing
- Equivocating proposer (or a double-signing compromised key) permanently splits peers: `/sync` does not replace a forked chain (tests `test_equivocating_proposer_fork_is_contained_not_silent`, `test_sync_does_not_replace_forked_chain`). Nodes stay valid but disagree, and nothing alerts. Accept for MVP (PoA trust assumption); document, and consider exposing tip-hash divergence in `/status`.

### Notes
- `/receive_tx` is unauthenticated and gossip is not re-gossiped; a peer down at submit time never gets the tx (feeds M3). Same open issue as REVIEW-mvp F1/F2 for tx content (NaN, timestamp) since `/receive_tx` is the gossip path.
- Round-robin enforced in `validate_chain` as well (`_check_block`), so a node reloading a ledger with an out-of-turn block refuses to start. Good.
- Authorised set fixed for chain life (god's decision on F6): fine with this design.
