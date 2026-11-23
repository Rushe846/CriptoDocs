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