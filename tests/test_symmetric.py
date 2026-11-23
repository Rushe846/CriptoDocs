"""AES-256-GCM: pruebas positivas y negativas (práctica 2, apartado 5)."""
import pytest

from cripto_docs import config
from cripto_docs.crypto import symmetric
from cripto_docs.exceptions import IntegrityError, InvalidInputError

AAD = b"cabecera"
MSG = b"Transfer 100 euros"


@pytest.fixture
def key():
    return symmetric.generate_key()


def test_roundtrip(key):
    assert symmetric.decrypt(key, symmetric.encrypt(key, MSG, AAD), AAD) == MSG


def test_empty_plaintext_roundtrip(key):
    assert symmetric.decrypt(key, symmetric.encrypt(key, b"", AAD), AAD) == b""


def test_key_is_256_bit_and_random():
    keys = {symmetric.generate_key() for _ in range(50)}
    assert len(keys) == 50 and all(len(k) == 32 for k in keys)


def test_same_message_gives_different_ciphertext(key):
    """Contraste con el CBC de IV fijo de la práctica 2: nonce nuevo en cada cifrado."""
    assert symmetric.encrypt(key, MSG, AAD) != symmetric.encrypt(key, MSG, AAD)


def test_nonces_never_repeat(key):
    nonces = {symmetric.encrypt(key, b"x")[: config.GCM_NONCE_BYTES] for _ in range(2000)}
    assert len(nonces) == 2000


@pytest.mark.parametrize("region", ["nonce", "ciphertext", "tag"])
def test_any_single_bit_flip_is_rejected(key, region):
    blob = bytearray(symmetric.encrypt(key, MSG, AAD))
    pos = {"nonce": 0, "ciphertext": config.GCM_NONCE_BYTES + 1, "tag": len(blob) - 1}[region]
    blob[pos] ^= 0x01
    with pytest.raises(IntegrityError):
        symmetric.decrypt(key, bytes(blob), AAD)


def test_modified_aad_is_rejected(key):
    with pytest.raises(IntegrityError):
        symmetric.decrypt(key, symmetric.encrypt(key, MSG, AAD), b"cabecerA")


def test_wrong_key_is_rejected(key):
    with pytest.raises(IntegrityError):
        symmetric.decrypt(symmetric.generate_key(), symmetric.encrypt(key, MSG, AAD), AAD)


@pytest.mark.parametrize("size", [0, 5, config.GCM_NONCE_BYTES + config.GCM_TAG_BYTES - 1])
def test_truncated_blob_is_rejected(key, size):
    with pytest.raises(IntegrityError):
        symmetric.decrypt(key, b"\x00" * size, AAD)


@pytest.mark.parametrize("bad", [b"", b"1234567890123456", b"x" * 31, b"x" * 33, None])
def test_bad_key_length_is_rejected(bad):
    with pytest.raises(InvalidInputError):
        symmetric.encrypt(bad, MSG)
    with pytest.raises(InvalidInputError):
        symmetric.decrypt(bad, b"\x00" * 40)
