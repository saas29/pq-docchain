import copy
import pytest
import _adapter as A


def mk(keys, txs=None, **kw):
    pk, sk = keys
    c = A.new_chain([pk])
    txs = txs if txs is not None else [A.make_tx("d1")]
    return c, A.build_block(c, txs, sk, pk, **kw)


def test_hash_deterministic(keys):
    _, b = mk(keys)
    assert b.compute_hash() == b.compute_hash() == b.block_hash


def test_same_input_same_hash(keys):
    c, b1 = mk(keys, timestamp="2026-12-10T10:00:00+00:00")
    b2 = A.build_block(c, [A.make_tx("d1")], keys[1], keys[0], timestamp="2026-12-10T10:00:00+00:00")
    assert b1.block_hash == b2.block_hash


def test_round_trip(keys):
    _, b = mk(keys)
    b2 = A.blk.Block.from_dict(b.to_dict())
    assert b2 == b
    assert b2.to_dict() == b.to_dict()
    assert b2.compute_hash() == b.block_hash


def test_to_dict_is_json_serialisable(keys):
    import json
    _, b = mk(keys)
    json.dumps(b.to_dict())  # must not raise (bytes must be hex/base64 encoded)


@pytest.mark.parametrize("field,val", [
    ("index", 99),
    ("timestamp", "2030-01-01T00:00:00+00:00"),
    ("prev_hash", "ab" * 32),
    ("merkle_root", "cd" * 32),
])
def test_each_header_field_changes_hash(keys, field, val):
    _, b = mk(keys)
    h = b.block_hash
    setattr(b, field, val)
    assert b.compute_hash() != h


def test_proposer_pubkey_changes_hash(keys, other_keys):
    _, b = mk(keys)
    h = b.block_hash
    b.proposer_pubkey = other_keys[0]
    assert b.compute_hash() != h


def test_signature_is_not_part_of_hash(keys):
    _, b = mk(keys)
    h = b.compute_hash()
    b.signature = b"\x00" * 8 if isinstance(b.signature, bytes) else "00" * 8
    assert b.compute_hash() == h


# ---- merkle ----
def txs(n):
    return [A.make_tx(f"d{i}", f"c{i}".encode()) for i in range(n)]


@pytest.mark.parametrize("n", [0, 1, 2, 3, 4, 5, 7, 8])
def test_merkle_handles_leaf_counts_and_is_deterministic(n):
    r = A.merkle(txs(n))
    assert r == A.merkle(txs(n))
    assert r is not None


def test_merkle_empty_differs_from_nonempty():
    assert A.merkle([]) != A.merkle(txs(1))


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5])
def test_merkle_changes_when_any_tx_changes(n):
    base = txs(n)
    for i in range(n):
        t = copy.deepcopy(base)
        t[i]["hash"] = A.sha(b"other")
        assert A.merkle(t) != A.merkle(base), f"leaf {i} not committed"


def test_merkle_is_order_sensitive():
    t = txs(3)
    assert A.merkle(t) != A.merkle(list(reversed(t)))


def test_merkle_odd_count_not_ambiguous_with_duplicate_leaf():
    # [a,b,c] vs [a,b,c,c]: duplicating the last odd leaf (Bitcoin-style) must not make
    # two different tx lists share a root. (CVE-2012-2459 class.) Finding if equal.
    t = txs(3)
    assert A.merkle(t) != A.merkle(t + [t[-1]])


def test_merkle_covers_all_tx_fields():
    t = txs(2)
    for field, val in [("doc_id", "zzz"), ("timestamp", "2000-01-01T00:00:00+00:00"), ("metadata", {"k": 1})]:
        m = copy.deepcopy(t)
        m[0][field] = val
        assert A.merkle(m) != A.merkle(t), f"{field} not committed by merkle root"


def test_canonical_serialisation_independent_of_dict_key_order(keys):
    t1 = {"doc_id": "a", "hash": A.sha(b"a"), "timestamp": "2026-12-10T10:00:00+00:00", "metadata": {"x": 1, "y": 2}}
    t2 = {"metadata": {"y": 2, "x": 1}, "timestamp": t1["timestamp"], "hash": t1["hash"], "doc_id": "a"}
    assert A.merkle([t1]) == A.merkle([t2])
