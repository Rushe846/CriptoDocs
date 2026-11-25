"""Excepciones propias del proyecto."""


class CryptoDocsError(Exception):
    """Base de todas las excepciones del proyecto."""


class InvalidInputError(CryptoDocsError):
    """Entrada con formato o valor no válido."""


class WeakPasswordError(InvalidInputError):
    """La contraseña no cumple la política."""


class UserExistsError(CryptoDocsError):
    """El usuario ya está registrado."""


class AuthenticationError(CryptoDocsError):
    """Usuario o contraseña incorrectos (mensaje genérico a propósito)."""


class AccountLockedError(CryptoDocsError):
    """Demasiados fallos: hay que esperar antes de reintentar."""

    def __init__(self, seconds_left: int):
        super().__init__(f"Demasiados intentos. Espera {seconds_left} s.")
        self.seconds_left = seconds_left

# --- Núcleo criptográfico y PKI ---
class IntegrityError(CryptoDocsError):
    """Tag AES-GCM inválido: datos o AAD alterados, o clave incorrecta."""


class DecryptionError(CryptoDocsError):
    """Fallo al descifrar con RSA-OAEP (clave privada incorrecta o dato alterado)."""


class SignatureVerificationError(CryptoDocsError):
    """Firma digital inválida: el mensaje se rechaza."""


class KeystoreError(CryptoDocsError):
    """Keystore ilegible, manipulado, con permisos inseguros o clave incorrecta."""


class CertificateError(CryptoDocsError):
    """El certificado no supera la validación (cadena, vigencia, identidad, usos...)."""


class CertificateRevokedError(CertificateError):
    """El certificado figura en la CRL."""


class MalformedEnvelopeError(InvalidInputError):
    """Estructura binaria del sobre inválida (truncado, magic erróneo, bytes sobrantes)."""


class MessageExpiredError(CryptoDocsError):
    """Mensaje fuera de la ventana de validez temporal."""


class StegoError(CryptoDocsError):
    """Error en la esteganografía."""


class CapacityError(StegoError):
    """El mensaje no cabe en la imagen (límite de ocupación)."""


class UnsupportedImageError(StegoError):
    """Imagen no válida: solo se admite PNG."""


class ExtractionError(StegoError):
    """No hay un mensaje válido en la imagen (o la clave es incorrecta)."""




class MailboxError(CryptoDocsError):
    """Error al leer o escribir en el buzón."""


class ReplayError(CryptoDocsError):
    """Mensaje repetido: su id ya se recibió."""