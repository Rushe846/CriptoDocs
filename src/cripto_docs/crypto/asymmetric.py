"""RSA: cifrado de claves con OAEP y firma con PSS (práctica 3 y M5).

Decisiones:
  * RSA-3072 (>= 128 bit de seguridad). Se rechaza cualquier clave pública menor.
  * OAEP (SHA-256, MGF1-SHA256): cifrado aleatorio y resistente a ataques de texto cifrado
    elegido, a diferencia de PKCS#1 v1.5.
  * PSS (SHA-256, sal = longitud del hash): firma probabilística con prueba de seguridad.
    Dos firmas del mismo mensaje difieren (en la práctica 3 la PKCS1v15 era determinista).
  * Un par de claves por uso: este módulo no impone el uso, pero la PKI sí (KeyUsage).
"""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from cripto_docs import config
from cripto_docs.exceptions import DecryptionError, SignatureVerificationError, InvalidInputError
from cripto_docs.logging_setup import get_logger

log = get_logger(__name__)


def _oaep() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


def generate_rsa_keypair(bits: int = config.RSA_KEY_BITS) -> rsa.RSAPrivateKey:
    if bits < config.MIN_RSA_BITS:
        raise InvalidInputError(f"RSA de {bits} bit insuficiente (mínimo {config.MIN_RSA_BITS})")
    key = rsa.generate_private_key(public_exponent=config.RSA_PUBLIC_EXPONENT, key_size=bits)
    log.info("generado par RSA-%d (e=%d)", bits, config.RSA_PUBLIC_EXPONENT)
    return key


def check_public_key(key) -> rsa.RSAPublicKey:
    """Valida que sea RSA con tamaño suficiente. Úsese con toda clave pública externa."""
    if not isinstance(key, rsa.RSAPublicKey):
        raise InvalidInputError("se esperaba una clave pública RSA")
    if key.key_size < config.MIN_RSA_BITS:
        raise InvalidInputError(f"clave RSA de {key.key_size} bit rechazada (mínimo {config.MIN_RSA_BITS})")
    return key


# --- Serialización (DER: sin armadura, sin ambigüedad) ---
def private_key_to_der(key: rsa.RSAPrivateKey) -> bytes:
    """PKCS#8 SIN cifrar: sólo para proteger después con AES-GCM (keystore). Nunca a disco en claro."""
    return key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def private_key_from_der(der: bytes) -> rsa.RSAPrivateKey:
    try:
        key = serialization.load_der_private_key(der, password=None)
    except ValueError as exc:
        raise InvalidInputError("clave privada ilegible") from exc
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < config.MIN_RSA_BITS:
        raise InvalidInputError("clave privada RSA inválida o demasiado corta")
    return key


def public_key_to_der(key: rsa.RSAPublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def public_key_from_der(der: bytes) -> rsa.RSAPublicKey:
    try:
        return check_public_key(serialization.load_der_public_key(der))
    except ValueError as exc:
        raise InvalidInputError("clave pública ilegible") from exc


# --- Cifrado de claves (RSA-OAEP) ---
def oaep_encrypt(public_key: rsa.RSAPublicKey, data: bytes) -> bytes:
    check_public_key(public_key)
    try:
        return public_key.encrypt(data, _oaep())
    except ValueError as exc:  # dato demasiado largo para el módulo
        raise InvalidInputError("dato demasiado largo para RSA-OAEP") from exc


def oaep_decrypt(private_key: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
    try:
        return private_key.decrypt(ciphertext, _oaep())
    except ValueError as exc:
        log.warning("RSA-OAEP: descifrado rechazado")
        raise DecryptionError("RSA-OAEP: clave incorrecta o dato alterado") from exc


# --- Firma digital (RSA-PSS) ---
def pss_sign(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    sig = private_key.sign(data, _pss(), hashes.SHA256())
    log.debug("firma RSA-PSS-SHA256 (%d bit) de %d B", private_key.key_size, len(data))
    return sig


def pss_verify(public_key: rsa.RSAPublicKey, signature: bytes, data: bytes) -> None:
    """Silencioso si es válida; si no, SignatureVerificationError (nunca devuelve bool ignorable)."""
    check_public_key(public_key)
    try:
        public_key.verify(signature, data, _pss(), hashes.SHA256())
    except InvalidSignature as exc:
        log.warning("firma RSA-PSS inválida: rechazada")
        raise SignatureVerificationError("firma RSA-PSS inválida") from exc
