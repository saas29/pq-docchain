"""Spec section D rules 1-6, one test each (names are the mutation-check targets)."""
import copy
import pytest
import _adapter as A


def good(chain, keys, txs=None, **kw):
    return A.build_block(chain, txs or [A.make_tx("d1")], keys[1], keys[0], **kw)


def test_valid_block_accepted(chain, keys):
    assert A.try_add(chain, good(chain, keys))
    assert len(A.blocks_of(chain)) == 2  # genesis + 1
    assert A.is_valid(chain)


def test_rule1_block_hash_mismatch_rejected(chain, keys):
    b = good(chain, keys)
    b.block_hash = "00" * 32
    assert not A.try_add(chain, b)


def test_rule1_header_tamper_with_stale_hash_rejected(chain, keys):
    b = good(chain, keys)
    b.timestamp = "2031-01-01T00:00:00+00:00"  # header changed, hash+sig left alone
    assert not A.try_add(chain, b)


def test_rule2_bad_signature_rejected(chain, keys):
    b = good(chain, keys)
    s = bytearray(b.signature if isinstance(b.signature, bytes) else bytes.fromhex(b.signature))
    s[5] ^= 1
    b.signature = bytes(s) if isinstance(b.signature, bytes) else bytes(s).hex()
    assert not A.try_add(chain, b)


def test_rule2_signature_by_other_key_rejected(chain, keys, other_keys):
    b = good(chain, keys)
    A.resign(b, other_keys[1])  # hash correct, signed by a different key than proposer_pubkey
    assert not A.try_add(chain, b)


def test_rule2_hash_recomputed_but_old_signature_rejected(chain, keys):
    b = good(chain, keys)
    b.timestamp = b.timestamp[:-6] + "+00:01" if "+" in b.timestamp else b.timestamp + "0"
    A.rehash_only(b)  # consistent hash, signature now covers a different hash
    assert not A.try_add(chain, b)


def test_rule3_wrong_prev_hash_rejected(chain, keys):
    b = good(chain, keys, prev_hash="ab" * 32)  # correctly re-hashed and signed
    assert not A.try_add(chain, b)


def test_rule3_stale_fork_block_rejected(chain, keys):
    A.grow(chain, 2, keys[1], keys[0])
    b = good(chain, keys, prev_hash=A.blocks_of(chain)[1].block_hash, index=2)
    assert not A.try_add(chain, b)


def test_rule4_merkle_mismatch_rejected(chain, keys):
    b = good(chain, keys)
    b.merkle_root = "ee" * 32
    A.resign(b, keys[1])
    assert not A.try_add(chain, b)


def test_rule4_transaction_swapped_after_signing_rejected(chain, keys):
    b = good(chain, keys, txs=[A.make_tx("d1", b"real")])
    b.transactions = [A.make_tx("d1", b"forged")]  # header/sig untouched
    assert not A.try_add(chain, b)


def test_rule4_extra_transaction_injected_rejected(chain, keys):
    b = good(chain, keys, txs=[A.make_tx("d1")])
    b.transactions = b.transactions + [A.make_tx("evil")]
    assert not A.try_add(chain, b)


def test_rule5_unauthorised_proposer_rejected(chain, other_keys):
    # perfectly valid block, but signed by a key not in the authorised set
    b = A.build_block(chain, [A.make_tx("d1")], other_keys[1], other_keys[0])
    assert not A.try_add(chain, b)


def test_rule5_unauthorised_key_cannot_be_smuggled_into_proposer_field(chain, keys, other_keys):
    b = good(chain, keys)
    b.proposer_pubkey = other_keys[0]
    A.resign(b, other_keys[1])
    assert not A.try_add(chain, b)


def test_rule6_rejected_block_not_appended(chain, keys):
    before = len(A.blocks_of(chain))
    b = good(chain, keys)
    b.block_hash = "00" * 32
    A.try_add(chain, b)
    assert len(A.blocks_of(chain)) == before
    assert A.is_valid(chain)
    assert A.try_add(chain, good(chain, keys))  # chain still usable after a rejection


# ---------- whole chain ----------
def test_chain_of_20_validates(chain20):
    assert len(A.blocks_of(chain20)) == 21
    assert A.is_valid(chain20)


def test_find_document_hit_and_miss(chain20):
    assert A.find(chain20, "doc-7") == A.sha(b"content-7")
    assert A.find(chain20, "nope") is None


def test_indices_contiguous_and_links_consistent(chain20):
    bl = A.blocks_of(chain20)
    for i, b in enumerate(bl):
        assert b.index == i
        if i:
            assert b.prev_hash == bl[i - 1].block_hash


def test_genesis_is_deterministic_across_instances(keys):
    a, b = A.new_chain([keys[0]]), A.new_chain([keys[0]])
    assert A.blocks_of(a)[0].block_hash == A.blocks_of(b)[0].block_hash


# ---------- tamper AFTER acceptance ----------
@pytest.mark.parametrize("which", [1, 10, 20])
def test_tamper_tx_hash_in_accepted_block_detected(chain20, which):
    A.blocks_of(chain20)[which].transactions[0]["hash"] = A.sha(b"forged")
    assert not A.is_valid(chain20)


def test_tamper_tx_and_fix_merkle_still_detected(chain20, keys):
    b = A.blocks_of(chain20)[5]
    b.transactions[0]["hash"] = A.sha(b"forged")
    b.merkle_root = A.merkle(b.transactions)
    assert not A.is_valid(chain20)  # block_hash/signature no longer match


def test_tamper_and_fully_rehash_resign_breaks_next_link(chain20, keys):
    b = A.blocks_of(chain20)[5]
    b.transactions[0]["hash"] = A.sha(b"forged")
    b.merkle_root = A.merkle(b.transactions)
    A.resign(b, keys[1])  # attacker holds the key: block 5 is self-consistent...
    assert not A.is_valid(chain20)  # ...but block 6.prev_hash no longer matches


def test_tamper_signature_in_accepted_block_detected(chain20):
    b = A.blocks_of(chain20)[3]
    s = bytearray(b.signature if isinstance(b.signature, bytes) else bytes.fromhex(b.signature))
    s[0] ^= 1
    b.signature = bytes(s) if isinstance(b.signature, bytes) else bytes(s).hex()
    assert not A.is_valid(chain20)


def test_removed_middle_block_detected(chain20):
    del A.blocks_of(chain20)[7]
    assert not A.is_valid(chain20)


def test_swapped_blocks_detected(chain20):
    bl = A.blocks_of(chain20)
    bl[4], bl[5] = bl[5], bl[4]
    assert not A.is_valid(chain20)


def test_proposer_removed_from_authorised_set_invalidates_chain(chain20, keys, other_keys):
    # validate_chain re-checks rule 5 end-to-end; if impl stores no auth set per height this is a finding
    chain20.authorized = [other_keys[0]]
    assert not A.is_valid(chain20)
