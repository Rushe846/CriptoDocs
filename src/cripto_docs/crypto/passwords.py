"""Creación y comprobación de credenciales."""
import hmac
import os

from cripto_docs import config
from cripto_docs.crypto.kdf import (INFO_KEYSTORE, INFO_LOGIN,
                                    derive_master_key, derive_subkey)


def create_credentials(password: str) -> tuple[bytes, bytes]:
    """Devuelve (sal, verificador) para guardar en la BD."""
    salt = os.urandom(config.SALT_SIZE)
    master = derive_master_key(password, salt)
    return salt, derive_subkey(master, INFO_LOGIN)


def check_password(password: str, salt: bytes, verifier: bytes) -> bytes | None:
    """Si la contraseña es correcta devuelve la clave del keystore; si no, None."""
    master = derive_master_key(password, salt)
    candidate = derive_subkey(master, INFO_LOGIN)
    if hmac.compare_digest(candidate, verifier):
        return derive_subkey(master, INFO_KEYSTORE)
    return None