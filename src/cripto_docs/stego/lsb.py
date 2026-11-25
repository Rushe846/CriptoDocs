"""LSB matching en PNG. Recibe y devuelve bytes (PNG), sin tocar disco."""
import io
import os
import struct

import numpy as np
from PIL import Image, UnidentifiedImageError

from cripto_docs import config
from cripto_docs.crypto.kdf import derive_subkey
from cripto_docs.exceptions import (CapacityError, ExtractionError,
                                    InvalidInputError, UnsupportedImageError)
from cripto_docs.logging_setup import get_logger
from cripto_docs.stego.permutation import chacha_permutation, image_key

log = get_logger(__name__)

INFO_STEGO_POSITIONS = b"cripto_docs/stego/positions/v1"
_WRAPPED_BITS = config.RSA_BLOCK_BYTES * 8
_LEN_BITS = 32
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def load_png(data: bytes) -> np.ndarray:
    """PNG -> array (alto, ancho, 3) uint8. Rechaza JPEG y cualquier otro formato."""
    if not data.startswith(_PNG_MAGIC):
        raise UnsupportedImageError("solo se admite PNG (JPEG destruye los bits ocultos)")
    try:
        with Image.open(io.BytesIO(data)) as img:
            if img.format != "PNG":
                raise UnsupportedImageError("solo se admite PNG")
            if img.width * img.height > config.STEGO_MAX_PIXELS:
                raise UnsupportedImageError("imagen demasiado grande")
            return np.array(img.convert("RGB"), dtype=np.uint8)
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise UnsupportedImageError("PNG ilegible") from exc


def _to_png(pixels: np.ndarray) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(pixels).save(buf, format="PNG")
    return buf.getvalue()


def _bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _embed(flat: np.ndarray, positions: np.ndarray, bits: np.ndarray) -> None:
    """LSB matching: si el bit no coincide, suma o resta 1 al azar (os.urandom).

    En los bordes de bloque de 4 se elige la dirección que no cambia valor >> 2.
    """
    cur = flat[positions]
    diff = (cur & 1) != bits
    pos = positions[diff]
    vals = cur[diff].astype(np.int16)
    coin = np.frombuffer(os.urandom(vals.size), dtype=np.uint8) & 1
    step = np.where(coin == 1, 1, -1).astype(np.int16)
    step[vals % 4 == 3] = -1   # 3 -> 2 (no 4); también evita el desbordamiento en 255
    step[vals % 4 == 0] = 1    # 0 -> 1 (no -1); también evita el desbordamiento en 0
    flat[pos] = (vals + step).astype(np.uint8)


def _orders(flat: np.ndarray, pixels: np.ndarray, dek: bytes | None):
    """Posiciones de la clave envuelta (solo imagen) y del resto (secretas, de la DEK)."""
    perm_img = chacha_permutation(image_key(pixels), flat.size)
    wrapped_pos = perm_img[:_WRAPPED_BITS]
    if dek is None:
        return wrapped_pos, None
    rest = perm_img[_WRAPPED_BITS:]
    perm_secret = chacha_permutation(derive_subkey(dek, INFO_STEGO_POSITIONS), rest.size)
    return wrapped_pos, rest[perm_secret]


def hide(cover_png: bytes, wrapped_key: bytes, body: bytes, dek: bytes) -> bytes:
    """Oculta el sobre en el PNG y devuelve el PNG resultante."""
    if len(wrapped_key) != config.RSA_BLOCK_BYTES:
        raise InvalidInputError("clave envuelta de tamaño incorrecto")
    if len(dek) != config.AES_KEY_BYTES:
        raise InvalidInputError("DEK de tamaño incorrecto")

    pixels = load_png(cover_png)
    flat = pixels.ravel()  # vista: al modificar flat se modifica pixels
    payload = struct.pack(">I", len(body)) + body
    needed = _WRAPPED_BITS + 8 * len(payload)
    limit = int(flat.size * config.STEGO_MAX_OCCUPANCY)
    if needed > limit:
        raise CapacityError(
            f"el mensaje necesita {needed} bits y el límite de la imagen es {limit} "
            f"({config.STEGO_MAX_OCCUPANCY:.0%} de su capacidad)")

    wrapped_pos, secret_order = _orders(flat, pixels, dek)  # antes de modificar nada
    _embed(flat, wrapped_pos, _bits(wrapped_key))
    _embed(flat, secret_order[: 8 * len(payload)], _bits(payload))
    log.debug("LSB matching: %d bits (%.1f%% de la capacidad), posiciones con ChaCha20",
              needed, 100 * needed / flat.size)
    return _to_png(pixels)


def extract_wrapped_key(stego_png: bytes) -> bytes:
    """Paso 1 del receptor: lee la clave envuelta (solo necesita la imagen)."""
    pixels = load_png(stego_png)
    flat = pixels.ravel()
    if flat.size < _WRAPPED_BITS + 2 * _LEN_BITS:
        raise ExtractionError("imagen demasiado pequeña para contener un mensaje")
    wrapped_pos, _ = _orders(flat, pixels, None)
    return np.packbits(flat[wrapped_pos] & 1).tobytes()


def extract_body(stego_png: bytes, dek: bytes) -> bytes:
    """Paso 2 del receptor: con la DEK ya recuperada, lee el resto del sobre."""
    if len(dek) != config.AES_KEY_BYTES:
        raise InvalidInputError("DEK de tamaño incorrecto")
    pixels = load_png(stego_png)
    flat = pixels.ravel()
    if flat.size < _WRAPPED_BITS + 2 * _LEN_BITS:
        raise ExtractionError("imagen demasiado pequeña para contener un mensaje")
    _, secret_order = _orders(flat, pixels, dek)

    length = struct.unpack(">I", np.packbits(flat[secret_order[:_LEN_BITS]] & 1).tobytes())[0]
    limit = int(flat.size * config.STEGO_MAX_OCCUPANCY) - _WRAPPED_BITS
    if length == 0 or _LEN_BITS + 8 * length > limit:
        raise ExtractionError("no hay un mensaje válido en la imagen (o la clave es incorrecta)")
    body_pos = secret_order[_LEN_BITS : _LEN_BITS + 8 * length]
    return np.packbits(flat[body_pos] & 1).tobytes()