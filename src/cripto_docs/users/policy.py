"""Validación de usuario y contraseña."""
import re
from functools import lru_cache

from cripto_docs import config
from cripto_docs.exceptions import InvalidInputError, WeakPasswordError


def validate_username(username: str) -> None:
    if not isinstance(username, str) or not re.fullmatch(config.USERNAME_PATTERN, username):
        raise InvalidInputError("Usuario no válido (3-32 caracteres: letras, números, _ . -).")


@lru_cache(maxsize=1)
def _forbidden() -> frozenset[str]:
    try:
        text = config.DICTIONARY_PATH.read_text(encoding="utf-8", errors="ignore")
    except FileNotFoundError:
        return frozenset()
    return frozenset(w.strip().casefold() for w in text.splitlines() if w.strip())


def validate_password(password: str) -> None:
    if not isinstance(password, str):
        raise InvalidInputError("La contraseña debe ser texto.")
    if len(password) < config.MIN_PASSWORD_LENGTH:
        raise WeakPasswordError(f"Mínimo {config.MIN_PASSWORD_LENGTH} caracteres.")
    if len(password) > config.MAX_PASSWORD_LENGTH:
        raise InvalidInputError("Contraseña demasiado larga.")
    if password.casefold() in _forbidden():
        raise WeakPasswordError("Contraseña demasiado común (está en el diccionario).")