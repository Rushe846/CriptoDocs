"""Keystore: claves privadas cifradas en disco."""
import json
import os
import stat

import pytest

from cripto_docs.crypto import asymmetric, keystore
from cripto_docs.exceptions import InvalidInputError, KeystoreError

PW = "correct Horse battery 7!"  # sólo para protect_secret (passphrase de la CA)
KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))


@pytest.fixture(scope="module")
def created(tmp_path_factory):
    path = tmp_path_factory.mktemp("ks") / "alice.json"
    return path, keystore.create(path, "alice", KEY)


@pytest.fixture
def ks(tmp_path):
    path = tmp_path / "alice.json"
    keystore.create(path, "alice", KEY)
    return path


def _edit(path, fn):
    doc = json.loads(path.read_text())
    fn(doc)
    path.write_text(json.dumps(doc))
    os.chmod(path, 0o600)


def test_roundtrip_recovers_same_keys(created):
    path, keys = created
    again = keystore.unlock(path, KEY)
    assert again.username == "alice"
    assert asymmetric.public_key_to_der(again.sign_public) == asymmetric.public_key_to_der(keys.sign_public)
    assert asymmetric.public_key_to_der(again.enc_public) == asymmetric.public_key_to_der(keys.enc_public)


def test_sign_and_enc_are_different_keys(created):
    _, keys = created
    assert asymmetric.public_key_to_der(keys.sign_public) != asymmetric.public_key_to_der(keys.enc_public)


def test_unlocked_keys_work(created):
    path, _ = created
    keys = keystore.unlock(path, KEY)
    asymmetric.pss_verify(keys.sign_public, asymmetric.pss_sign(keys.sign_private, b"m"), b"m")
    assert asymmetric.oaep_decrypt(keys.enc_private, asymmetric.oaep_encrypt(keys.enc_public, b"k")) == b"k"


def test_wrong_key_is_rejected(created):
    path, _ = created
    with pytest.raises(KeystoreError):
        keystore.unlock(path, OTHER_KEY)


def test_nothing_sensitive_in_clear(created):
    path, keys = created
    raw = path.read_bytes()
    assert KEY not in raw and KEY.hex().encode() not in raw
    for k in (keys.sign_private, keys.enc_private):
        assert asymmetric.private_key_to_der(k)[40:80] not in raw  # fragmento interior del PKCS#8
        assert b"PRIVATE KEY" not in raw


@pytest.mark.skipif(os.name != "posix", reason="permisos POSIX")
def test_file_is_0600(created):
    path, _ = created
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="permisos POSIX")
def test_loose_permissions_are_refused(ks):
    os.chmod(ks, 0o644)
    with pytest.raises(KeystoreError):
        keystore.unlock(ks, KEY)


def test_tampered_blob_is_rejected(ks):
    import base64

    def flip(doc):
        blob = bytearray(base64.b64decode(doc["keys"]["sign"]))
        blob[20] ^= 1
        doc["keys"]["sign"] = base64.b64encode(bytes(blob)).decode()

    _edit(ks, flip)
    with pytest.raises(KeystoreError):
        keystore.unlock(ks, KEY)


def test_swapping_sign_and_enc_blobs_is_rejected(ks):
    def swap(doc):
        doc["keys"]["sign"], doc["keys"]["enc"] = doc["keys"]["enc"], doc["keys"]["sign"]

    _edit(ks, swap)
    with pytest.raises(KeystoreError):
        keystore.unlock(ks, KEY)


def test_renaming_owner_is_rejected(ks):
    _edit(ks, lambda d: d.__setitem__("username", "mallory"))
    with pytest.raises(KeystoreError):
        keystore.unlock(ks, KEY)


def test_expected_username_mismatch(ks):
    with pytest.raises(KeystoreError):
        keystore.unlock(ks, KEY, expected_username="bob")


def test_does_not_overwrite_existing_keystore(ks):
    with pytest.raises(KeystoreError):
        keystore.create(ks, "alice", KEY)


@pytest.mark.parametrize("bad", ["ab", "a b c", "../etc", "x" * 40, "a'; DROP TABLE users;--"])
def test_invalid_username_is_rejected(tmp_path, bad):
    with pytest.raises(InvalidInputError):
        keystore.create(tmp_path / "k.json", bad, KEY)


def test_garbage_files_are_rejected(tmp_path):
    p = tmp_path / "junk.json"
    p.write_bytes(b"no soy json")
    os.chmod(p, 0o600)
    with pytest.raises(KeystoreError):
        keystore.unlock(p, KEY)
    with pytest.raises(KeystoreError):
        keystore.unlock(tmp_path / "missing.json", KEY)


@pytest.mark.parametrize("bad", [b"", b"x" * 16, b"x" * 31, b"x" * 33, None])
def test_keystore_key_must_be_32_bytes(tmp_path, bad):
    with pytest.raises(InvalidInputError):
        keystore.create(tmp_path / "k.json", "alice", bad)


def test_with_real_login_session(tmp_path):
    """Integración con users.service: la Session.keystore_key del login abre el keystore."""
    from cripto_docs.users import service

    db = tmp_path / "users.db"
    service.register("alice", "correct Horse battery 7!", db_path=db)
    path = tmp_path / "alice.json"
    created = keystore.create(path, "alice", service.login("alice", "correct Horse battery 7!", db_path=db).keystore_key)
    again = keystore.unlock(path, service.login("alice", "correct Horse battery 7!", db_path=db).keystore_key)
    assert asymmetric.public_key_to_der(created.sign_public) == asymmetric.public_key_to_der(again.sign_public)


def test_protect_secret_roundtrip_and_wrong_password():
    data = keystore.protect_secret(b"secreto", PW, label="x", aad=b"ctx")
    assert keystore.unprotect_secret(data, PW, label="x", aad=b"ctx") == b"secreto"
    with pytest.raises(KeystoreError):
        keystore.unprotect_secret(data, "otra contraseña larga 9", label="x", aad=b"ctx")
    with pytest.raises(KeystoreError):
        keystore.unprotect_secret(data, PW, label="x", aad=b"otro contexto")
