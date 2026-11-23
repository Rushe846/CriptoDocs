"""Almacén de usuarios en SQLite. Siempre consultas parametrizadas."""
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

_SCHEMA = """CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    salt BLOB NOT NULL,
    verifier BLOB NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0
)"""


@dataclass(frozen=True)
class UserRow:
    username: str
    salt: bytes
    verifier: bytes
    failed_attempts: int
    locked_until: float


@contextmanager
def _db(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute(_SCHEMA)
        with conn:  # commit / rollback
            yield conn
    finally:
        conn.close()
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def create_user(path: Path, username: str, salt: bytes, verifier: bytes) -> None:
    """Lanza sqlite3.IntegrityError si el usuario ya existe."""
    with _db(path) as conn:
        conn.execute("INSERT INTO users (username, salt, verifier) VALUES (?, ?, ?)",
                     (username, salt, verifier))


def get_user(path: Path, username: str) -> UserRow | None:
    with _db(path) as conn:
        row = conn.execute(
            "SELECT username, salt, verifier, failed_attempts, locked_until "
            "FROM users WHERE username = ?", (username,)).fetchone()
    return UserRow(*row) if row else None


def set_attempts(path: Path, username: str, failed: int, locked_until: float) -> None:
    with _db(path) as conn:
        conn.execute("UPDATE users SET failed_attempts = ?, locked_until = ? "
                     "WHERE username = ?", (failed, locked_until, username))