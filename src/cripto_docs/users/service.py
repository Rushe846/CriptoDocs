"""Registro y login. Es lo que usa el resto del proyecto."""
import math
import os
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from cripto_docs import config
from cripto_docs.crypto.passwords import check_password, create_credentials
from cripto_docs.exceptions import (AccountLockedError, AuthenticationError,
                                    UserExistsError)
from cripto_docs.logging_setup import get_logger
from cripto_docs.users import db
from cripto_docs.users.policy import validate_password, validate_username

log = get_logger(__name__)

_GENERIC_ERROR = "Usuario o contraseña incorrectos."
# Para gastar el mismo tiempo cuando el usuario no existe
_DUMMY_SALT = os.urandom(config.SALT_SIZE)
_DUMMY_VERIFIER = os.urandom(32)


@dataclass(frozen=True)
class Session:
    username: str
    keystore_key: bytes  # 32 bytes: cifra/descifra las claves privadas del usuario


def register(username: str, password: str, db_path: Path | None = None) -> None:
    validate_username(username)
    validate_password(password)
    salt, verifier = create_credentials(password)
    try:
        db.create_user(db_path or config.DB_PATH, username, salt, verifier)
    except sqlite3.IntegrityError:
        raise UserExistsError("Ese usuario ya existe.") from None
    log.debug("usuario registrado: %s", username)


def login(username: str, password: str, db_path: Path | None = None) -> Session:
    path = db_path or config.DB_PATH
    valid_input = (isinstance(username, str) and isinstance(password, str)
                   and len(password) <= config.MAX_PASSWORD_LENGTH)
    row = db.get_user(path, username) if valid_input else None

    if row is None:
        if valid_input:
            check_password(password, _DUMMY_SALT, _DUMMY_VERIFIER)
        raise AuthenticationError(_GENERIC_ERROR)

    now = time.time()
    if row.locked_until > now:
        raise AccountLockedError(math.ceil(row.locked_until - now))

    keystore_key = check_password(password, row.salt, row.verifier)
    if keystore_key is None:
        fails = row.failed_attempts + 1
        locked_until = 0.0
        if fails >= config.FAILS_BEFORE_DELAY:
            exp = fails - config.FAILS_BEFORE_DELAY
            delay = min(config.BASE_DELAY_SECONDS * 2 ** exp, config.MAX_DELAY_SECONDS)
            locked_until = now + delay
        db.set_attempts(path, username, fails, locked_until)
        log.debug("login fallido (intento %d)", fails)
        raise AuthenticationError(_GENERIC_ERROR)

    db.set_attempts(path, username, 0, 0.0)
    return Session(username=username, keystore_key=keystore_key)