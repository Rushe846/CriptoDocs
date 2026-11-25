"""Permutaciones pseudoaleatorias con ChaCha20."""
import hashlib

import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

IMG_KEY_DOMAIN = b"cripto_docs/stego/img-key/v1"


def image_key(pixels: np.ndarray) -> bytes:
    """Hash de la imagen sin sus 2 bits bajos.

    Es invariante al incrustar, porque lsb.py nunca cambia el valor >> 2.
    """
    h = hashlib.sha256()
    h.update(IMG_KEY_DOMAIN)
    h.update(np.array(pixels.shape, dtype=">u4").tobytes())
    h.update(np.ascontiguousarray(pixels >> 2).tobytes())
    return h.digest()


def chacha_permutation(key: bytes, n: int) -> np.ndarray:
    """Permutación de 0..n-1 determinista a partir de la clave.

    Se genera keystream de ChaCha20 (64 bit por posición) y se ordena.
    El nonce fijo es válido porque cada clave se usa una sola vez
    (la de la DEK es nueva por documento y la de la imagen solo sirve para esto).
    """
    if len(key) != 32:
        raise ValueError("la clave de la permutación debe tener 32 bytes")
    if n <= 0:
        return np.empty(0, dtype=np.int64)
    encryptor = Cipher(algorithms.ChaCha20(key, bytes(16)), mode=None).encryptor()
    stream = encryptor.update(bytes(8 * n))
    return np.argsort(np.frombuffer(stream, dtype=">u8"), kind="stable")