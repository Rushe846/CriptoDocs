"""Cifrado simétrico autenticado: AES-256-GCM (práctica 2, apartado 5).

Formato del resultado: nonce(12) || ciphertext || tag(16).

Gestión de nonces: se generan de forma aleatoria (os.urandom) para cada cifrado. Con nonces
aleatorios de 96 bit el límite seguro es ~2^32 mensajes por clave; en esta aplicación cada
clave de documento cifra UN solo mensaje y las claves de keystore se usan un par de veces, así
que no se reutiliza nunca el par (clave, nonce).
"""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cripto_docs import config
from cripto_docs.exceptions import IntegrityError, InvalidInputError
from cripto_docs.logging_setup import get_logger

log = get_logger(__name__)


def generate_key() -> bytes:
    """Clave AES-256 aleatoria (CSPRNG del sistema operativo)."""
    return AESGCM.generate_key(bit_length=config.AES_KEY_BYTES * 8)


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != config.AES_KEY_BYTES:
        raise InvalidInputError(f"la clave AES debe tener {config.AES_KEY_BYTES} bytes")


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Cifra y autentica `plaintext`; `aad` se autentica pero no se cifra."""
    _check_key(key)
    nonce = os.urandom(config.GCM_NONCE_BYTES)
    blob = nonce + AESGCM(bytes(key)).encrypt(nonce, plaintext, aad)
    log.debug("AES-%d-GCM: cifrados %d B (nonce 96 bit, tag 128 bit)", len(key) * 8, len(plaintext))
    return blob


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Descifra y verifica el tag. Cualquier alteración lanza IntegrityError (no se devuelve nada)."""
    _check_key(key)
    if len(blob) < config.GCM_NONCE_BYTES + config.GCM_TAG_BYTES:
        raise IntegrityError("datos cifrados demasiado cortos")
    nonce, ct = blob[: config.GCM_NONCE_BYTES], blob[config.GCM_NONCE_BYTES :]
    try:
        return AESGCM(bytes(key)).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        log.warning("AES-GCM: tag inválido, datos rechazados")
        raise IntegrityError("tag AES-GCM inválido: datos o AAD alterados, o clave incorrecta") from exc
