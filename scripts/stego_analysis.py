#!/usr/bin/env python3
"""Fase 4: PSNR y chi-cuadrado sobre una foto real, LSB matching frente a LSB replacement.

Uso:   python scripts/stego_analysis.py foto.png [--fractions 0.05 0.125 0.25] [--runs 3]

Qué hace: carga la foto (se reduce si pasa de STEGO_MAX_PIXELS), oculta el mismo número de bits
aleatorios (un sobre cifrado es indistinguible de ruido) en las mismas posiciones con
  * LSB matching    -> el código real del proyecto (stego.lsb.hide), y
  * LSB replacement -> sobrescribir el bit bajo (el método ingenuo que queremos evitar),
y mide, antes y después: PSNR, fracción de valores modificados y el chi-cuadrado de pares
de valores (Westfeld-Pfitzmann, stego.metrics.chi_square_pairs).

Cómo leer el chi-cuadrado: p cercano a 1 = los pares (2k, 2k+1) están igualados (huella de
LSB replacement); p cercano a 0 = histograma natural de una foto sin tocar.
Imprime tablas en Markdown, listas para pegar en la memoria.
"""
import argparse
import io
import os
import sys
from pathlib import Path

import numpy as np
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cripto_docs import config  # noqa: E402
from cripto_docs.stego import lsb  # noqa: E402
from cripto_docs.stego.metrics import chi_square_pairs, psnr  # noqa: E402
from cripto_docs.stego.permutation import chacha_permutation  # noqa: E402

WRAPPED_BITS = config.RSA_BLOCK_BYTES * 8
LEN_BITS = 32


def load_photo(path: Path) -> tuple[bytes, np.ndarray, tuple[int, int]]:
    """Devuelve (PNG, píxeles, tamaño original). Acepta cualquier formato; guarda como PNG."""
    with Image.open(path) as img:
        original = img.size
        img = img.convert("RGB")
        if img.width * img.height > config.STEGO_MAX_PIXELS:
            img.thumbnail((2000, 2000), Image.LANCZOS)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
    png = buf.getvalue()
    return png, lsb.load_png(png), original


def replace_lsb(pixels: np.ndarray, nbits: int, rng_key: bytes) -> np.ndarray:
    """LSB replacement en posiciones pseudoaleatorias (mismo reparto que el método bueno)."""
    out = pixels.copy()
    flat = out.ravel()
    positions = chacha_permutation(rng_key, flat.size)[:nbits]
    bits = np.unpackbits(np.frombuffer(os.urandom((nbits + 7) // 8), dtype=np.uint8))[:nbits]
    flat[positions] = (flat[positions] & 0xFE) | bits
    return out


def analyse(png: bytes, pixels: np.ndarray, fraction: float) -> dict:
    total = pixels.size
    nbits = int(total * fraction)
    body_len = (nbits - WRAPPED_BITS - LEN_BITS) // 8
    if body_len < 1:
        raise SystemExit(f"la imagen es demasiado pequeña para el {fraction:.1%} de ocupación")
    nbits = WRAPPED_BITS + LEN_BITS + 8 * body_len

    stego = lsb.load_png(lsb.hide(png, os.urandom(config.RSA_BLOCK_BYTES), os.urandom(body_len),
                                  os.urandom(config.AES_KEY_BYTES)))
    replaced = replace_lsb(pixels, nbits, os.urandom(32))
    row = {"fraction": fraction, "bits": nbits, "bytes": body_len}
    for name, img in (("matching", stego), ("replacement", replaced)):
        chi2, dof, p = chi_square_pairs(img)
        row[name] = {"psnr": psnr(pixels, img), "changed": float(np.mean(img != pixels)),
                     "chi2": chi2, "dof": dof, "p": p,
                     "max_delta": int(np.abs(img.astype(int) - pixels.astype(int)).max())}
    return row


_ES = str.maketrans(",.", ".,")


def num(x: float, nd: int = 2) -> str:
    """Formato español: 1.234,56."""
    return "inf" if x == float("inf") else f"{x:,.{nd}f}".translate(_ES)


def fmt_p(p: float) -> str:
    return "nan" if p != p else ("<0,0001" if p < 1e-4 else num(p, 4))


def chi_cell(chi2: float, dof: int) -> str:
    """chi2 por grado de libertad: ~1 con ruido de pares igualados; miles en una foto natural."""
    return f"{num(chi2 / dof if dof else 0, 1)}"


def average(runs: list[dict]) -> dict:
    """Media de varias ejecuciones (la carga útil y la moneda del ±1 son aleatorias en cada una)."""
    out = {k: runs[0][k] for k in ("fraction", "bits", "bytes")}
    for method in ("matching", "replacement"):
        out[method] = {k: float(np.mean([r[method][k] for r in runs])) for k in ("psnr", "changed", "chi2", "p")}
        out[method]["dof"] = runs[0][method]["dof"]
        out[method]["max_delta"] = max(r[method]["max_delta"] for r in runs)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("photo", type=Path, help="foto real (PNG, JPEG...; se guarda como PNG)")
    ap.add_argument("--fractions", type=float, nargs="+", default=[0.05, 0.125, config.STEGO_MAX_OCCUPANCY],
                    help="fracción de los valores RGB que se usa para ocultar (máx. %(default)s)")
    ap.add_argument("--runs", type=int, default=1, help="repeticiones con carga aleatoria distinta (se promedian)")
    args = ap.parse_args()

    png, pixels, original = load_photo(args.photo)
    chi2, dof, p = chi_square_pairs(pixels)
    h, w, _ = pixels.shape
    h, w, _ = pixels.shape
    print(f"Foto: {args.photo.name}  original {original[0]}x{original[1]}  analizada {w}x{h} "
          f"({num(pixels.size, 0)} valores RGB, límite {config.STEGO_MAX_OCCUPANCY:.0%} = "
          f"{num(int(pixels.size * config.STEGO_MAX_OCCUPANCY), 0)} bits)")
    print(f"Foto original sin ocultar: chi2 = {num(chi2)} ({dof} g.l.), chi2/g.l. = {chi_cell(chi2, dof)}, "
          f"p = {fmt_p(p)}\n", flush=True)

    rows = [average([analyse(png, pixels, f) for _ in range(args.runs)]) for f in args.fractions]

    print("| Ocupación | Carga útil | Método | PSNR (dB) | Valores cambiados | Cambio máx. | chi2/g.l. | p |")
    print("|---|---|---|---|---|---|---|---|")
    print(f"| 0 % | - | foto original | inf | 0 % | 0 | {chi_cell(chi2, dof)} | {fmt_p(p)} |")
    for r in rows:
        for key, label in (("matching", "LSB matching (proyecto)"), ("replacement", "LSB replacement")):
            m = r[key]
            print(f"| {num(100 * r['fraction'], 1)} % | {num(r['bytes'], 0)} B | {label} | {num(m['psnr'])} | "
                  f"{num(100 * m['changed'])} % | ±{m['max_delta']} | {chi_cell(m['chi2'], m['dof'])} | "
                  f"{fmt_p(m['p'])} |")

    last = rows[-1]
    print(f"\nLectura (ocupación {num(100 * last['fraction'], 1)} %): chi2/g.l. pasa de {chi_cell(chi2, dof)} (foto limpia) a "
          f"{chi_cell(last['replacement']['chi2'], last['replacement']['dof'])} con replacement y a "
          f"{chi_cell(last['matching']['chi2'], last['matching']['dof'])} con matching.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
