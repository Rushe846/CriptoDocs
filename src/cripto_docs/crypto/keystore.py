"""Keystore: claves privadas de un usuario cifradas en disco.

Cada usuario tiene DOS pares RSA-3072 independientes (nunca se usa una clave para dos fines):
  * "sign": firma digital (RSA-PSS)
  * "enc" : descifrado de las claves de documento (RSA-OAEP)

Protección en reposo (la contraseña NO entra aquí: la usa el login, módulo users/):
  login: contraseña --scrypt--> clave maestra --HKDF(INFO_KEYSTORE)--> session.keystore_key (32 B)
  aquí : keystore_key --HKDF(info=uso)--> subclave --AES-256-GCM--> clave privada (PKCS#8)
El AAD liga cada blob a (usuario, uso): no se pueden intercambiar claves entre usuarios ni entre
firma y cifrado. Fichero con permisos 0600; se rechaza si está más abierto (en POSIX).

Limitación asumida: con el keystore robado, el atacante sólo puede intentar adivinar la
contraseña offline; el coste lo marca scrypt (N=2^17, ~128 MiB por intento).
"""
import base64
import binascii
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from cripto_docs import config
from cripto_docs.crypto import asymmetric, symmetric
from cripto_docs.crypto.kdf import derive_master_key, derive_subkey
from cripto_docs.exceptions import IntegrityError, InvalidInputError, KeystoreError
from cripto_docs.logging_setup import get_logger
from cripto_docs.users.policy import validate_username

log = get_logger(__name__)

VERSION = 1
LABEL_SIGN = "sign"
LABEL_ENC = "enc"


# --- utilidades de fichero privado (las reutiliza también la CA) ---
def write_private_file(path: Path, data: bytes, *, overwrite: bool = False) -> None:
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        raise KeystoreError(f"{path.name} ya existe: no se sobrescribe")
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def read_private_file(path: Path) -> bytes:
    path = Path(path)
    try:
        st = path.stat()
    except FileNotFoundError as exc:
        raise KeystoreError(f"no existe {path.name}") from exc
    if os.name == "posix" and stat.S_IMODE(st.st_mode) & 0o077:
        raise KeystoreError(f"permisos inseguros en {path.name} ({oct(stat.S_IMODE(st.st_mode))}); se exige 0600")
    return path.read_bytes()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise KeystoreError("fichero con formato inválido") from exc


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != config.AES_KEY_BYTES:
        raise InvalidInputError(f"la clave del keystore debe tener {config.AES_KEY_BYTES} bytes")


def _aad(username: str, label: str) -> bytes:
    return f"cripto-docs/keystore/v{VERSION}|{username}|{label}".encode()


def _subkey(key: bytes, label: str) -> bytes:
    return derive_subkey(bytes(key), b"cripto-docs/keystore-wrap/v1/" + label.encode())


# --- protección de un secreto suelto con contraseña (la usa la CA para su clave) ---
def protect_secret(secret: bytes, passphrase: str, *, label: str, aad: bytes) -> bytes:
    """JSON(salt, blob): `secret` cifrado bajo una clave derivada de la passphrase con scrypt."""
    salt = os.urandom(config.SALT_SIZE)
    key = derive_subkey(derive_master_key(passphrase, salt), b"cripto-docs/secret-wrap/v1/" + label.encode())
    blob = symmetric.encrypt(key, secret, aad)
    return json.dumps({"version": VERSION, "salt": _b64(salt), "blob": _b64(blob)}).encode()


def unprotect_secret(data: bytes, passphrase: str, *, label: str, aad: bytes) -> bytes:
    try:
        doc = json.loads(data)
        salt, blob = _unb64(doc["salt"]), _unb64(doc["blob"])
    except (ValueError, KeyError, TypeError) as exc:
        raise KeystoreError("fichero protegido con formato inválido") from exc
    if len(salt) < config.SALT_SIZE:
        raise KeystoreError("sal inválida")
    key = derive_subkey(derive_master_key(passphrase, salt), b"cripto-docs/secret-wrap/v1/" + label.encode())
    try:
        return symmetric.decrypt(key, blob, aad)
    except IntegrityError as exc:
        raise KeystoreError("passphrase incorrecta o fichero manipulado") from exc


# --- keystore de usuario ---
@dataclass(frozen=True)
class UserKeys:
    username: str
    sign_private: rsa.RSAPrivateKey
    enc_private: rsa.RSAPrivateKey

    @property
    def sign_public(self) -> rsa.RSAPublicKey:
        return self.sign_private.public_key()

    @property
    def enc_public(self) -> rsa.RSAPublicKey:
        return self.enc_private.public_key()


def create(path: Path, username: str, keystore_key: bytes) -> UserKeys:
    """Genera las dos claves del usuario y las guarda cifradas. No sobrescribe un keystore existente.

    `keystore_key` es `Session.keystore_key` (32 bytes) devuelto por users.service.login().
    """
    validate_username(username)
    _check_key(keystore_key)
    sign, enc = asymmetric.generate_rsa_keypair(), asymmetric.generate_rsa_keypair()
    doc = {
        "version": VERSION,
        "username": username,
        "keys": {
            label: _b64(symmetric.encrypt(_subkey(keystore_key, label), asymmetric.private_key_to_der(key), _aad(username, label)))
            for label, key in ((LABEL_SIGN, sign), (LABEL_ENC, enc))
        },
    }
    write_private_file(path, json.dumps(doc).encode())
    log.info("keystore de '%s' creado: 2xRSA-%d cifradas con AES-256-GCM", username, config.RSA_KEY_BITS)
    return UserKeys(username, sign, enc)


def unlock(path: Path, keystore_key: bytes, *, expected_username: str = None) -> UserKeys:
    """Descifra las claves privadas. Clave incorrecta o fichero alterado -> KeystoreError."""
    _check_key(keystore_key)
    raw = read_private_file(path)
    try:
        doc = json.loads(raw)
        username, keys = doc["username"], doc["keys"]
        if doc["version"] != VERSION or not isinstance(username, str):
            raise ValueError
        blobs = {label: _unb64(keys[label]) for label in (LABEL_SIGN, LABEL_ENC)}
    except (ValueError, KeyError, TypeError) as exc:
        raise KeystoreError("keystore con formato inválido") from exc
    if expected_username is not None and username != expected_username:
        raise KeystoreError("el keystore pertenece a otro usuario")

    loaded = {}
    for label, blob in blobs.items():
        try:
            der = symmetric.decrypt(_subkey(keystore_key, label), blob, _aad(username, label))
            loaded[label] = asymmetric.private_key_from_der(der)
        except IntegrityError as exc:
            log.warning("keystore de '%s': clave incorrecta o fichero manipulado", username)
            raise KeystoreError("clave incorrecta o keystore manipulado") from exc
        except InvalidInputError as exc:
            raise KeystoreError("clave privada del keystore inválida") from exc
    log.info("keystore de '%s' desbloqueado", username)
    return UserKeys(username, loaded[LABEL_SIGN], loaded[LABEL_ENC])
