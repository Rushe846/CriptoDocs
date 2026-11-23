"""Derivación de claves: scrypt (contraseña -> clave maestra) y HKDF (subclaves)."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from cripto_docs import config
from cripto_docs.logging_setup import get_logger

log = get_logger(__name__)

# Un info distinto por uso: el verificador de login NO sirve para el keystore.
INFO_LOGIN = b"cripto-docs/login-verifier/v1"
INFO_KEYSTORE = b"cripto-docs/keystore-key/v1"


def derive_master_key(password: str, salt: bytes) -> bytes:
    """scrypt: contraseña + sal -> 32 bytes."""
    log.debug("scrypt N=%d r=%d p=%d, salida %d bytes",
              config.SCRYPT_N, config.SCRYPT_R, config.SCRYPT_P,
              config.DERIVED_KEY_SIZE)
    kdf = Scrypt(salt=salt, length=config.DERIVED_KEY_SIZE,
                 n=config.SCRYPT_N, r=config.SCRYPT_R, p=config.SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def derive_subkey(master: bytes, info: bytes) -> bytes:
    """HKDF-SHA256: clave maestra + info -> subclave de 32 bytes."""
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=None, info=info).derive(master)