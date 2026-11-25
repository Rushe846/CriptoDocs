"""Protección contra replay: ids de mensaje ya recibidos.

Se registra el id (128 bit) SOLO después de verificar firma y tag, para que un atacante no
pueda "quemar" ids con basura. Los ids se borran cuando su mensaje ya no pasaría la
ventana de validez de open_envelope (ENVELOPE_MAX_AGE_SECONDS + margen de reloj).
"""
import os
import sqlite3
import time
from pathlib import Path
from typing import Optional

from cripto_docs import config
from cripto_docs.exceptions import InvalidInputError, ReplayError
from cripto_docs.logging_setup import get_logger

log = get_logger(__name__)

MSG_ID_BYTES = 16
_SCHEMA = "CREATE TABLE IF NOT EXISTS seen (msg_id BLOB PRIMARY KEY, timestamp INTEGER NOT NULL)"


class ReplayGuard:
    def __init__(self, db_path: Path):
        self.path = Path(db_path)

    def register(self, msg_id: bytes, timestamp: int, *, now: Optional[float] = None) -> None:
        """Anota el id. Si ya estaba, lanza ReplayError."""
        if not isinstance(msg_id, (bytes, bytearray)) or len(msg_id) != MSG_ID_BYTES:
            raise InvalidInputError(f"el id de mensaje debe tener {MSG_ID_BYTES} bytes")
        now = time.time() if now is None else now
        cutoff = int(now - (config.ENVELOPE_MAX_AGE_SECONDS + config.CLOCK_SKEW_SECONDS))

        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(_SCHEMA)
            with conn:  # borrado de ids antiguos
                conn.execute("DELETE FROM seen WHERE timestamp < ?", (cutoff,))
            try:
                with conn:
                    conn.execute("INSERT INTO seen (msg_id, timestamp) VALUES (?, ?)",
                                 (bytes(msg_id), int(timestamp)))
            except sqlite3.IntegrityError:
                log.warning("replay detectado: id %s ya recibido", bytes(msg_id).hex()[:8])
                raise ReplayError("mensaje repetido (replay): ya se recibió antes") from None
        finally:
            conn.close()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
