"""RSA-OAEP y RSA-PSS (práctica 3): pruebas positivas y negativas."""
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from cripto_docs import config
from cripto_docs.crypto import asymmetric
from cripto_docs.exceptions import DecryptionError, SignatureVerificationError, InvalidInputError

MSG = b"Transfer 100 euros"


@pytest.fixture(scope="module")
def key():
    return asymmetric.generate_rsa_keypair()


@pytest.fixture(scope="module")
def other():
    return asymmetric.generate_rsa_keypair()


def test_default_key_size_is_3072(key):
    assert key.key_size == 3072


def test_generating_weak_key_is_refused():
    with pytest.raises(InvalidInputError):
        asymmetric.generate_rsa_keypair(2048)


def test_oaep_roundtrip(key):
    assert asymmetric.oaep_decrypt(key, asymmetric.oaep_encrypt(key.public_key(), MSG)) == MSG


def test_oaep_is_randomized(key):
    """Práctica 3 (main4): mismo mensaje y clave -> cifrados distintos."""
    a = asymmetric.oaep_encrypt(key.public_key(), MSG)
    b = asymmetric.oaep_encrypt(key.public_key(), MSG)
    assert a != b and len(a) == config.RSA_BLOCK_BYTES


def test_oaep_wrong_private_key_is_rejected(key, other):
    with pytest.raises(DecryptionError):
        asymmetric.oaep_decrypt(other, asymmetric.oaep_encrypt(key.public_key(), MSG))


def test_oaep_tampered_ciphertext_is_rejected(key):
    ct = bytearray(asymmetric.oaep_encrypt(key.public_key(), MSG))
    ct[10] ^= 1
    with pytest.raises(DecryptionError):
        asymmetric.oaep_decrypt(key, bytes(ct))


def test_oaep_too_long_data_is_rejected(key):
    with pytest.raises(InvalidInputError):
        asymmetric.oaep_encrypt(key.public_key(), b"x" * 400)


def test_pss_roundtrip(key):
    asymmetric.pss_verify(key.public_key(), asymmetric.pss_sign(key, MSG), MSG)


def test_pss_is_probabilistic_but_both_signatures_verify(key):
    """Práctica 3 (main2): PKCS1v15 daba dos firmas iguales; PSS no."""
    s1, s2 = asymmetric.pss_sign(key, MSG), asymmetric.pss_sign(key, MSG)
    assert s1 != s2
    asymmetric.pss_verify(key.public_key(), s1, MSG)
    asymmetric.pss_verify(key.public_key(), s2, MSG)


def test_pss_modified_message_is_rejected(key):
    sig = asymmetric.pss_sign(key, MSG)
    with pytest.raises(SignatureVerificationError):
        asymmetric.pss_verify(key.public_key(), sig, MSG + b"!")


def test_pss_modified_signature_is_rejected(key):
    sig = bytearray(asymmetric.pss_sign(key, MSG))
    sig[0] ^= 1
    with pytest.raises(SignatureVerificationError):
        asymmetric.pss_verify(key.public_key(), bytes(sig), MSG)


def test_pss_signature_from_other_key_is_rejected(key, other):
    with pytest.raises(SignatureVerificationError):
        asymmetric.pss_verify(key.public_key(), asymmetric.pss_sign(other, MSG), MSG)


def test_pss_truncated_signature_is_rejected(key):
    with pytest.raises(SignatureVerificationError):
        asymmetric.pss_verify(key.public_key(), asymmetric.pss_sign(key, MSG)[:-1], MSG)


def test_public_key_below_minimum_is_rejected():
    weak = rsa.generate_private_key(65537, 2048).public_key()
    with pytest.raises(InvalidInputError):
        asymmetric.check_public_key(weak)
    with pytest.raises(InvalidInputError):
        asymmetric.oaep_encrypt(weak, MSG)


def test_non_rsa_public_key_is_rejected():
    with pytest.raises(InvalidInputError):
        asymmetric.check_public_key(ec.generate_private_key(ec.SECP256R1()).public_key())


def test_der_roundtrip(key):
    priv = asymmetric.private_key_from_der(asymmetric.private_key_to_der(key))
    pub = asymmetric.public_key_from_der(asymmetric.public_key_to_der(key.public_key()))
    asymmetric.pss_verify(pub, asymmetric.pss_sign(priv, MSG), MSG)


def test_garbage_der_is_rejected():
    with pytest.raises(InvalidInputError):
        asymmetric.private_key_from_der(b"basura")
    with pytest.raises(InvalidInputError):
        asymmetric.public_key_from_der(b"basura")
