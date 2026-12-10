import pytest
import _adapter as A


@pytest.fixture(scope="session")
def keys():
    """ML-DSA-65 proposer keypair (pk, sk) -- generated once, keygen can be slow on the pure-Python backend."""
    return A.keypair()


@pytest.fixture(scope="session")
def other_keys():
    return A.keypair()


@pytest.fixture
def chain(keys):
    return A.new_chain([keys[0]])


@pytest.fixture
def chain20(keys):
    c = A.new_chain([keys[0]])
    A.grow(c, 20, keys[1], keys[0])
    return c
