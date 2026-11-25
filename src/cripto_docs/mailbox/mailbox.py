"""Buzón: carpeta pública y NO confiable donde se dejan las imágenes.

No se le pide nada de seguridad: cualquiera puede leer, copiar, borrar o volver a dejar
ficheros. La protección está en el sobre (cifrado, firma) y en el control de replay.
"""
import os
import re
from pathlib import Path

from cripto_docs.exceptions import InvalidInputError, MailboxError
from cripto_docs.logging_setup import get_logger

log = get_logger(__name__)

# Solo nombres simples: sin barras ni "..", para que nadie se salga de la carpeta.
_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\.png$")
MAX_IMAGE_BYTES = 32 * 1024 * 1024


class Mailbox:
    def __init__(self, directory: Path):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def _path(self, name: str) -> Path:
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise InvalidInputError("nombre de fichero de buzón no válido")
        return self.directory / name

    def drop(self, png: bytes) -> str:
        """Deja una imagen con nombre aleatorio (no revela emisor ni destinatario)."""
        if not isinstance(png, (bytes, bytearray)) or not png:
            raise InvalidInputError("imagen vacía")
        if len(png) > MAX_IMAGE_BYTES:
            raise InvalidInputError("imagen demasiado grande para el buzón")
        name = os.urandom(8).hex() + ".png"
        with open(self._path(name), "xb") as fh:  # "x": nunca sobrescribe
            fh.write(png)
        log.debug("imagen depositada en el buzón: %s (%d B)", name, len(png))
        return name

    def names(self) -> list[str]:
        return sorted(
            p.name for p in self.directory.iterdir() if p.is_file() and _NAME_RE.fullmatch(p.name)
        )

    def read(self, name: str) -> bytes:
        path = self._path(name)
        try:
            if path.stat().st_size > MAX_IMAGE_BYTES:
                raise InvalidInputError("imagen demasiado grande")
            return path.read_bytes()
        except FileNotFoundError as exc:
            raise MailboxError(f"no existe {name} en el buzón") from exc

    def remove(self, name: str) -> None:
        try:
            self._path(name).unlink()
        except FileNotFoundError:
            pass
