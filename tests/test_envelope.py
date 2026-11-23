"""Sobre seguro: AES-256-GCM + RSA-OAEP + RSA-PSS."""
import struct

import pytest

from cripto_docs import config
from cripto_docs.crypto import asymmetric, envelope, symmetric
from cripto_docs.exceptions import (
    DecryptionError, IntegrityError, MalformedEnvelopeError, MessageExpiredError,
    SignatureVerificationError, InvalidInputError,
)

NOW = 1_800_000_000.0
MSG = b"documento confidencial"


@pytest.fixture(scope="module")
def alice():
    return asymmetric.generate_rsa_keypair()  # clave de firma de alice


@pytest.fixture(scope="module")
def bob():
    return asymmetric.generate_rsa_keypair()  # clave de cifrado de bob


@pytest.fixture
def sealed(alice, bob):
    return envelope.seal(MSG, "alice", "bob", alice, bob.public_key(), now=NOW)


def open_ok(sealed, alice, bob, *, recipient="bob", now=NOW):
    dek = envelope.unwrap_dek(bob, sealed.wrapped_key)
    return envelope.open_envelope(sealed.wrapped_key, sealed.body, dek, alice.public_key(), recipient, now=now)


def header_len(sender="alice", recipient="bob"):
    return 4 + 1 + 16 + 8 + 1 + len(sender) + 1 + len(recipient)


def resign(body, alice, wrapped_key, *, mutate):
    """Atacante que SÍ posee la clave de firma del emisor: modifica el sobre y vuelve a firmarlo."""
    p = envelope._parse(body)
    header_bytes, blob = mutate(p.header_bytes, p.blob)
    new = header_bytes + struct.pack(">I", len(blob)) + blob
    sig = asymmetric.pss_sign(alice, envelope._signed(header_bytes, wrapped_key, blob))
    return new + sig


def test_roundtrip(sealed, alice, bob):
    header, plaintext = open_ok(sealed, alice, bob)
    assert plaintext == MSG
    assert (header.sender, header.recipient, header.timestamp) == ("alice", "bob", int(NOW))


def test_sizes_and_pieces(sealed):
    assert len(sealed.wrapped_key) == config.RSA_BLOCK_BYTES == 384
    assert len(sealed.dek) == 32
    assert envelope.peek_header(sealed.body).sender == "alice"


def test_dek_does_not_appear_in_repr_or_body(sealed):
    assert sealed.dek.hex() not in repr(sealed)
    assert sealed.dek not in sealed.body and sealed.dek not in sealed.wrapped_key


def test_fresh_dek_nonce_and_id_per_message(alice, bob):
    a = envelope.seal(MSG, "alice", "bob", alice, bob.public_key())
    b = envelope.seal(MSG, "alice", "bob", alice, bob.public_key())
    assert a.dek != b.dek and a.wrapped_key != b.wrapped_key and a.body != b.body
    assert envelope.peek_header(a.body).msg_id != envelope.peek_header(b.body).msg_id
    nonce = lambda s: s.body[header_len() + 4 : header_len() + 4 + config.GCM_NONCE_BYTES]
    assert nonce(a) != nonce(b)


@pytest.mark.parametrize("where", ["msg_id", "sender", "recipient_name", "blob_nonce", "ciphertext", "tag", "signature"])
def test_single_bit_flip_in_body_is_rejected(sealed, alice, bob, where):
    hl = header_len()
    pos = {
        "msg_id": 6, "sender": 30, "recipient_name": hl - 1,
        "blob_nonce": hl + 4, "ciphertext": hl + 4 + config.GCM_NONCE_BYTES + 2,
        "tag": len(sealed.body) - config.RSA_BLOCK_BYTES - 1, "signature": len(sealed.body) - 3,
    }[where]
    bad = bytearray(sealed.body)
    bad[pos] ^= 0x01
    forged = envelope.SealedEnvelope(sealed.wrapped_key, bytes(bad), sealed.dek)
    with pytest.raises((SignatureVerificationError, MalformedEnvelopeError)):
        open_ok(forged, alice, bob)


def test_tampered_wrapped_key_is_rejected(sealed, bob):
    bad = bytearray(sealed.wrapped_key)
    bad[5] ^= 1
    with pytest.raises(DecryptionError):
        envelope.unwrap_dek(bob, bytes(bad))


def test_rewrapping_same_dek_breaks_signature(sealed, alice, bob):
    """La clave envuelta va firmada y en el AAD: no se puede cambiar aunque lleve la misma DEK."""
    other_wrap = asymmetric.oaep_encrypt(bob.public_key(), sealed.dek)
    with pytest.raises(SignatureVerificationError):
        envelope.open_envelope(other_wrap, sealed.body, sealed.dek, alice.public_key(), "bob", now=NOW)


def test_signature_from_other_key_is_rejected(sealed, bob):
    with pytest.raises(SignatureVerificationError):
        envelope.open_envelope(
            sealed.wrapped_key, sealed.body, sealed.dek, asymmetric.generate_rsa_keypair().public_key(), "bob", now=NOW
        )


def test_valid_signature_but_modified_ciphertext_fails_gcm(sealed, alice, bob):
    def flip(hb, blob):
        b = bytearray(blob)
        b[config.GCM_NONCE_BYTES] ^= 1
        return hb, bytes(b)

    body = resign(sealed.body, alice, sealed.wrapped_key, mutate=flip)
    with pytest.raises(IntegrityError):
        envelope.open_envelope(sealed.wrapped_key, body, sealed.dek, alice.public_key(), "bob", now=NOW)


def test_valid_signature_but_modified_header_fails_gcm_aad(sealed, alice, bob):
    """Con la clave de firma robada, cambiar el emisor/fecha en la cabecera rompe el AAD de GCM."""
    def change_id(hb, blob):
        return hb[:5] + bytes(16) + hb[21:], blob

    body = resign(sealed.body, alice, sealed.wrapped_key, mutate=change_id)
    with pytest.raises(IntegrityError):
        envelope.open_envelope(sealed.wrapped_key, body, sealed.dek, alice.public_key(), "bob", now=NOW)


def test_wrong_dek_is_rejected(sealed, alice):
    with pytest.raises(IntegrityError):
        envelope.open_envelope(sealed.wrapped_key, sealed.body, symmetric.generate_key(), alice.public_key(), "bob", now=NOW)


def test_third_party_cannot_unwrap(sealed):
    with pytest.raises(DecryptionError):
        envelope.unwrap_dek(asymmetric.generate_rsa_keypair(), sealed.wrapped_key)


def test_wrong_recipient_is_rejected(sealed, alice, bob):
    with pytest.raises(InvalidInputError):
        open_ok(sealed, alice, bob, recipient="carol")


@pytest.mark.parametrize("delta", [config.ENVELOPE_MAX_AGE_SECONDS + 10, -(config.CLOCK_SKEW_SECONDS + 10)])
def test_expired_or_future_message_is_rejected(sealed, alice, bob, delta):
    """delta>0: el mensaje es demasiado viejo; delta<0: viene del futuro (reloj del emisor adelantado)."""
    with pytest.raises(MessageExpiredError):
        open_ok(sealed, alice, bob, now=NOW + delta)


def test_message_within_window_is_accepted(sealed, alice, bob):
    open_ok(sealed, alice, bob, now=NOW + config.ENVELOPE_MAX_AGE_SECONDS - 10)


@pytest.mark.parametrize("cut", [0, 3, 10, 50, -1, -400])
def test_truncated_body_is_rejected(sealed, cut):
    body = sealed.body[:cut]
    with pytest.raises(MalformedEnvelopeError):
        envelope._parse(body)


def test_garbage_and_trailing_bytes_are_rejected(sealed):
    for bad in (b"", b"XXXX" + sealed.body[4:], sealed.body + b"x", sealed.body[:4] + b"\x09" + sealed.body[5:]):
        with pytest.raises(MalformedEnvelopeError):
            envelope.peek_header(bad)


def test_wrapped_key_with_wrong_length_is_rejected(sealed, bob):
    with pytest.raises(MalformedEnvelopeError):
        envelope.unwrap_dek(bob, sealed.wrapped_key[:-1])


def test_invalid_names_are_refused_when_sealing(alice, bob):
    for who in ("a", "x" * 40, "a b", "../x", "al\nice"):
        with pytest.raises(InvalidInputError):
            envelope.seal(MSG, who, "bob", alice, bob.public_key())


def test_too_large_document_is_refused(alice, bob):
    with pytest.raises(InvalidInputError):
        envelope.seal(b"x" * (config.MAX_PLAINTEXT_BYTES + 1), "alice", "bob", alice, bob.public_key())


def test_weak_recipient_key_is_refused(alice):
    from cryptography.hazmat.primitives.asymmetric import rsa

    with pytest.raises(InvalidInputError):
        envelope.seal(MSG, "alice", "bob", alice, rsa.generate_private_key(65537, 2048).public_key())


def test_empty_document_roundtrip(alice, bob):
    s = envelope.seal(b"", "alice", "bob", alice, bob.public_key(), now=NOW)
    assert open_ok(s, alice, bob)[1] == b""
