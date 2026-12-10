"""Step 7 security read: replay, canonicalisation, timestamps, duplicates."""
import copy
from datetime import datetime, timedelta, timezone
import pytest
import _adapter as A


def iso(dt):
    return dt.isoformat()


def test_replay_same_block_twice_rejected(chain, keys):
    b = A.build_block(chain, [A.make_tx("d1")], keys[1], keys[0])
    assert A.try_add(chain, b)
    assert not A.try_add(chain, copy.deepcopy(b))
    assert len(A.blocks_of(chain)) == 2


def test_wrong_index_rejected(chain, keys):
    b = A.build_block(chain, [A.make_tx("d1")], keys[1], keys[0], index=5)
    assert not A.try_add(chain, b)


def test_duplicate_doc_id_across_blocks_rejected(chain, keys):
    assert A.try_add(chain, A.build_block(chain, [A.make_tx("same", b"v1")], keys[1], keys[0]))
    b2 = A.build_block(chain, [A.make_tx("same", b"v2")], keys[1], keys[0])
    assert not A.try_add(chain, b2)
    assert A.find(chain, "same") == A.sha(b"v1")  # first one wins, not overwritten


def test_duplicate_doc_id_within_one_block_rejected(chain, keys):
    b = A.build_block(chain, [A.make_tx("x", b"1"), A.make_tx("x", b"2")], keys[1], keys[0])
    assert not A.try_add(chain, b)


def test_timestamp_far_future_rejected(chain, keys):
    ts = iso(datetime.now(timezone.utc) + timedelta(hours=1))
    assert not A.try_add(chain, A.build_block(chain, [A.make_tx("d1")], keys[1], keys[0], timestamp=ts))


def test_timestamp_before_previous_block_rejected(chain, keys):
    A.grow(chain, 1, keys[1], keys[0])
    ts = iso(datetime.now(timezone.utc) - timedelta(hours=1))
    assert not A.try_add(chain, A.build_block(chain, [A.make_tx("d9")], keys[1], keys[0], timestamp=ts))


def test_timestamp_within_clock_skew_accepted(chain, keys):
    ts = iso(datetime.now(timezone.utc) + timedelta(minutes=2))  # plan: +/-5 min tolerance
    assert A.try_add(chain, A.build_block(chain, [A.make_tx("d1")], keys[1], keys[0], timestamp=ts))


def test_timestamp_non_iso_garbage_rejected(chain, keys):
    assert not A.try_add(chain, A.build_block(chain, [A.make_tx("d1")], keys[1], keys[0], timestamp="yesterday-ish"))


def test_signature_binds_header_not_just_transactions(chain, keys):
    """Signature must cover prev_hash/index/timestamp (via block_hash), not only the tx list."""
    b = A.build_block(chain, [A.make_tx("d1")], keys[1], keys[0])
    forged = copy.deepcopy(b)
    forged.timestamp = iso(datetime.now(timezone.utc) + timedelta(minutes=1))
    A.rehash_only(forged)  # attacker can recompute hash but can't re-sign
    assert not A.try_add(chain, forged)


def test_no_field_concatenation_ambiguity(keys):
    """('ab','c') vs ('a','bc'): fields must be delimited/length-prefixed or JSON, not bare-concatenated."""
    pk, sk = keys
    c = A.new_chain([pk])
    t1 = A.make_tx("ab"); t1["metadata"] = {"n": "c"}
    t2 = A.make_tx("a");  t2["metadata"] = {"n": "bc"}
    assert A.merkle([t1]) != A.merkle([t2])


def test_hash_not_affected_by_unicode_normalisation_surprises(keys):
    pk, sk = keys
    c = A.new_chain([pk])
    t1 = A.make_tx("caf\u00e9")        # precomposed
    t2 = A.make_tx("cafe\u0301")       # combining accent
    assert A.merkle([t1]) != A.merkle([t2])  # distinct ids stay distinct (no silent normalisation collisions)


def test_authorised_set_empty_rejects_everything(keys):
    c = A.new_chain([])
    assert not A.try_add(c, A.build_block(c, [A.make_tx("d1")], keys[1], keys[0]))


def test_empty_block_policy_is_consistent(chain, keys):
    """Empty block either rejected or accepted+valid; chain must never end up accepted-but-invalid."""
    b = A.build_block(chain, [], keys[1], keys[0])
    if A.try_add(chain, b):
        assert A.is_valid(chain)


def test_over_max_tx_per_block_rejected(chain, keys):
    txs = [A.make_tx(f"m{i}") for i in range(11)]  # default max_tx_per_block=10
    assert not A.try_add(chain, A.build_block(chain, txs, keys[1], keys[0]))
