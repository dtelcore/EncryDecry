import pytest

from encrydecry.kem import generate_keypair, generate_shared_key


@pytest.fixture(scope="session")
def hybrid_keys():
    public, private = generate_keypair()
    return public, private, generate_shared_key()
