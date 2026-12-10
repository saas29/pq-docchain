import pytest
import _adapter as A

MSG = b"block-hash-bytes-0123456789abcdef"


def flip(b, i=0):
    b = bytearray(b)
    b[i] ^= 0x01
    return bytes(b)


@pytest.mark.parametrize("scheme", A.SCHEMES)
def test_sign_verify_valid(scheme):
    pk, sk = A.keypair(scheme)
    sig = A.sign(sk, MSG, scheme)
    assert A.verify(pk, MSG, sig, scheme) is True


@pytest.mark.parametrize("scheme", A.SCHEMES)
def test_verify_rejects_flipped_message_bit(scheme):
    pk, sk = A.keypair(scheme)
    sig = A.sign(sk, MSG, scheme)
    assert A.verify(pk, flip(MSG), sig, scheme) is False


@pytest.mark.parametrize("scheme", A.SCHEMES)
@pytest.mark.parametrize("pos", [0, -1])
def test_verify_rejects_flipped_signature_bit(scheme, pos):
    pk, sk = A.keypair(scheme)
    sig = A.sign(sk, MSG, scheme)
    assert A.verify(pk, MSG, flip(sig, pos), scheme) is False


@pytest.mark.parametrize("scheme", A.SCHEMES)
def test_verify_rejects_wrong_key(scheme):
    pk, sk = A.keypair(scheme)
    pk2, _ = A.keypair(scheme)
    assert A.verify(pk2, MSG, A.sign(sk, MSG, scheme), scheme) is False


@pytest.mark.parametrize("scheme", A.SCHEMES)
@pytest.mark.parametrize("junk", [b"", b"\x00", b"\x00" * 100])
def test_verify_garbage_signature_returns_false_not_raise(scheme, junk):
    pk, _ = A.keypair(scheme)
    assert A.verify(pk, MSG, junk, scheme) is False


def test_verify_signature_truncated_or_extended():
    pk, sk = A.keypair()
    sig = A.sign(sk, MSG)
    assert A.verify(pk, MSG, sig[:-1]) is False
    assert A.verify(pk, MSG, sig + b"\x00") is False


@pytest.mark.parametrize("scheme", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_fips204_sizes(scheme):
    pk, sk = A.keypair(scheme)
    assert len(pk) == A.PK_SIZE[scheme]
    assert len(A.sign(sk, MSG, scheme)) == A.SIG_SIZE[scheme]


def test_signature_not_valid_across_schemes():
    pk44, sk44 = A.keypair("ML-DSA-44")
    sig = A.sign(sk44, MSG, "ML-DSA-44")
    assert A.verify(pk44, MSG, sig, "ML-DSA-65") is False


def test_keypairs_are_distinct():
    assert A.keypair()[0] != A.keypair()[0]


def test_sha256_determinism_and_known_vector():
    assert A.sha(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert A.sha(b"x") == A.sha(b"x")
    assert A.sha(b"x") != A.sha(b"y")
