import io
import os

import numpy as np
import pytest
from PIL import Image

from cripto_docs.exceptions import CapacityError, ExtractionError, UnsupportedImageError
from cripto_docs.stego.lsb import extract_body, extract_wrapped_key, hide, load_png
from cripto_docs.stego.metrics import psnr
from cripto_docs.stego.permutation import chacha_permutation, image_key


def png_bytes(pixels: np.ndarray) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(pixels).save(buf, format="PNG")
    return buf.getvalue()


def random_cover(size=256, seed=1) -> bytes:
    rng = np.random.default_rng(seed)
    return png_bytes(rng.integers(0, 256, (size, size, 3), dtype=np.uint8))


WRAPPED = os.urandom(384)
BODY = os.urandom(1000)
DEK = os.urandom(32)


def test_roundtrip():
    stego = hide(random_cover(), WRAPPED, BODY, DEK)
    assert extract_wrapped_key(stego) == WRAPPED
    assert extract_body(stego, DEK) == BODY


@pytest.mark.parametrize("value", [0, 255])
def test_roundtrip_en_los_bordes(value):
    cover = png_bytes(np.full((256, 256, 3), value, dtype=np.uint8))
    stego = hide(cover, WRAPPED, BODY, DEK)
    assert extract_wrapped_key(stego) == WRAPPED
    assert extract_body(stego, DEK) == BODY


def test_la_clave_de_la_imagen_no_cambia_al_incrustar():
    cover = random_cover()
    stego = hide(cover, WRAPPED, BODY, DEK)
    assert image_key(load_png(cover)) == image_key(load_png(stego))


def test_cambios_de_como_mucho_uno_y_psnr_alto():
    cover = random_cover()
    stego = hide(cover, WRAPPED, BODY, DEK)
    a, b = load_png(cover), load_png(stego)
    assert np.abs(a.astype(int) - b.astype(int)).max() <= 1
    assert psnr(a, b) > 45


def test_dek_incorrecta_falla():
    stego = hide(random_cover(), WRAPPED, BODY, DEK)
    with pytest.raises(ExtractionError):
        extract_body(stego, os.urandom(32))


def test_no_cabe():
    with pytest.raises(CapacityError):
        hide(random_cover(size=32), WRAPPED, BODY, DEK)


def test_jpeg_rechazado():
    buf = io.BytesIO()
    Image.fromarray(np.zeros((256, 256, 3), dtype=np.uint8)).save(buf, format="JPEG")
    with pytest.raises(UnsupportedImageError):
        hide(buf.getvalue(), WRAPPED, BODY, DEK)
    with pytest.raises(UnsupportedImageError):
        hide(b"esto no es una imagen", WRAPPED, BODY, DEK)


def test_permutacion_valida_y_determinista():
    key = os.urandom(32)
    p = chacha_permutation(key, 5000)
    assert np.array_equal(np.sort(p), np.arange(5000))
    assert np.array_equal(p, chacha_permutation(key, 5000))
    assert not np.array_equal(p, chacha_permutation(os.urandom(32), 5000))