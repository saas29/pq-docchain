"""Signature schemes behind one interface: ML-DSA-44/65/87 and ECDSA-P256.

Backends
--------
* ``OqsBackend``      ML-DSA via liboqs-python (needs the native liboqs library).
* ``PurePyBackend``   ML-DSA via ``dilithium-py`` (pure Python, FIPS 204, no native deps).
* ``EcdsaBackend``    ECDSA over NIST P-256 / SHA-256 via ``cryptography``.

Module-level ``generate_keypair / sign / verify`` pick a backend per scheme. liboqs is
preferred when importable; set ``PQCHAIN_BACKEND=purepy`` (or ``oqs``) to force one.
Keys and signatures are raw ``bytes``. ``verify`` never raises: any malformed input is False.
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod
from functools import lru_cache

MLDSA_SCHEMES = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
ECDSA_SCHEME = "ECDSA-P256"
ALL_SCHEMES = MLDSA_SCHEMES + (ECDSA_SCHEME,)
DEFAULT_SCHEME = "ML-DSA-65"


class SignatureScheme(ABC):
    """One signature algorithm. Keys/signatures are bytes."""

    name: str
    backend: str

    @abstractmethod
    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return ``(public_key, private_key)``."""

    @abstractmethod
    def sign(self, private_key: bytes, message: bytes) -> bytes: ...

    @abstractmethod
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...


class PurePyBackend(SignatureScheme):
    backend = "dilithium-py"

    def __init__(self, name: str):
        from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
        self.name = name
        self._impl = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}[name]

    def generate_keypair(self):
        pk, sk = self._impl.keygen()
        return bytes(pk), bytes(sk)

    def sign(self, private_key, message):
        return bytes(self._impl.sign(private_key, message))

    def verify(self, public_key, message, signature):
        try:
            return bool(self._impl.verify(public_key, message, signature))
        except Exception:
            return False


class OqsBackend(SignatureScheme):
    """liboqs-python backend. Not usable on machines without the native liboqs library."""
    backend = "liboqs"
    _ALIASES = {"ML-DSA-44": ("ML-DSA-44", "Dilithium2"),
                "ML-DSA-65": ("ML-DSA-65", "Dilithium3"),
                "ML-DSA-87": ("ML-DSA-87", "Dilithium5")}

    def __init__(self, name: str):
        import oqs  # raises if liboqs is missing
        self._oqs = oqs
        self.name = name
        enabled = set(oqs.get_enabled_sig_mechanisms())
        self._alg = next((a for a in self._ALIASES[name] if a in enabled), None)
        if self._alg is None:
            raise RuntimeError(f"liboqs has no mechanism for {name}")

    def generate_keypair(self):
        with self._oqs.Signature(self._alg) as s:
            pk = s.generate_keypair()
            return bytes(pk), bytes(s.export_secret_key())

    def sign(self, private_key, message):
        with self._oqs.Signature(self._alg, private_key) as s:
            return bytes(s.sign(message))

    def verify(self, public_key, message, signature):
        try:
            with self._oqs.Signature(self._alg) as s:
                return bool(s.verify(message, signature, public_key))
        except Exception:
            return False


class EcdsaBackend(SignatureScheme):
    """ECDSA P-256 with SHA-256. pk = uncompressed X9.62 point (65 B); sk = PKCS8 DER; sig = DER."""
    name = ECDSA_SCHEME
    backend = "cryptography"

    def generate_keypair(self):
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric import ec
        sk = ec.generate_private_key(ec.SECP256R1())
        pk = sk.public_key().public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)
        skb = sk.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
        return pk, skb

    def sign(self, private_key, message):
        from cryptography.hazmat.primitives import hashes, serialization as ser
        from cryptography.hazmat.primitives.asymmetric import ec
        sk = ser.load_der_private_key(private_key, password=None)
        return sk.sign(message, ec.ECDSA(hashes.SHA256()))

    def verify(self, public_key, message, signature):
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
            pk.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            return False


@lru_cache(maxsize=None)
def get_scheme(name: str = DEFAULT_SCHEME) -> SignatureScheme:
    if name == ECDSA_SCHEME:
        return EcdsaBackend()
    if name not in MLDSA_SCHEMES:
        raise ValueError(f"unknown scheme {name!r}; expected one of {ALL_SCHEMES}")
    want = os.environ.get("PQCHAIN_BACKEND", "").lower()
    if want != "purepy":
        try:
            return OqsBackend(name)
        except Exception:
            if want == "oqs":
                raise
    return PurePyBackend(name)


def backend_name(scheme: str = DEFAULT_SCHEME) -> str:
    """Which library implements ``scheme`` here (label benchmark results with this)."""
    return get_scheme(scheme).backend


def generate_keypair(scheme: str = DEFAULT_SCHEME) -> tuple[bytes, bytes]:
    return get_scheme(scheme).generate_keypair()


def sign(private_key: bytes, message: bytes, scheme: str = DEFAULT_SCHEME) -> bytes:
    return get_scheme(scheme).sign(private_key, message)


def verify(public_key: bytes, message: bytes, signature: bytes, scheme: str = DEFAULT_SCHEME) -> bool:
    if not all(isinstance(x, (bytes, bytearray)) for x in (public_key, message, signature)):
        return False
    return get_scheme(scheme).verify(bytes(public_key), bytes(message), bytes(signature))


def _self_test() -> None:
    msg = b"pqchain self-test message"
    for name in ALL_SCHEMES:
        pk, sk = generate_keypair(name)
        sig = sign(sk, msg, name)
        assert verify(pk, msg, sig, name) is True, f"{name}: valid signature rejected"
        bad_msg = bytes([msg[0] ^ 1]) + msg[1:]
        assert verify(pk, bad_msg, sig, name) is False, f"{name}: flipped message bit accepted"
        bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
        assert verify(pk, msg, bad_sig, name) is False, f"{name}: flipped signature bit accepted"
        print(f"PASS {name:11s} backend={backend_name(name):13s} pk={len(pk)}B sig={len(sig)}B")
    print("self-test OK")


if __name__ == "__main__":
    _self_test()
