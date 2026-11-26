#!/usr/bin/env python3
"""Compara la imagen portadora con la que hay en el buzón: cuánto y dónde cambió.

Uso:  python scripts/inspect_stego.py cat.png data/mailbox/<imagen>.png
      python scripts/inspect_stego.py cat.png data/mailbox/<imagen>.png --needle "documento confidencial"

Muestra el tamaño de ambas, el PSNR, el porcentaje de valores modificados (siempre ±1) y
comprueba que el texto del documento NO aparece en claro en la imagen. Además guarda
diferencia.png: cada valor modificado en blanco sobre negro (es solo para verlo; no se sube).
"""
import argparse
import math
import sys
from pathlib import Path

import numpy as np
from PIL import Image


def load_rgb(path: Path) -> np.ndarray:
    with Image.open(path) as img:
        return np.array(img.convert("RGB"), dtype=np.uint8)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("original", type=Path, help="imagen portadora (la de antes de enviar)")
    ap.add_argument("stego", type=Path, help="imagen del buzón (data/mailbox/xxxx.png)")
    ap.add_argument("--needle", default="documento confidencial", help="texto que NO debe aparecer en claro")
    ap.add_argument("--out", type=Path, default=Path("diferencia.png"), help="imagen de diferencias")
    args = ap.parse_args()

    a, b = load_rgb(args.original), load_rgb(args.stego)
    if a.shape != b.shape:
        print(f"Las imágenes tienen distinto tamaño: {a.shape} frente a {b.shape}")
        return 1

    diff = np.abs(a.astype(np.int16) - b.astype(np.int16))
    changed = diff > 0
    mse = float(np.mean(diff.astype(np.float64) ** 2))
    psnr = math.inf if mse == 0 else 10 * math.log10(255**2 / mse)

    print(f"Original : {args.original.name}  {a.shape[1]}x{a.shape[0]}  {args.original.stat().st_size:,} B")
    print(f"Buzón    : {args.stego.name}  {b.shape[1]}x{b.shape[0]}  {args.stego.stat().st_size:,} B")
    print(f"Valores RGB modificados: {int(changed.sum()):,} de {a.size:,} ({100 * changed.mean():.2f} %)")
    print(f"Cambio máximo en un valor: ±{int(diff.max())}   PSNR: {psnr:.2f} dB")

    needle = args.needle.encode("utf-8")
    in_file = needle in args.stego.read_bytes()
    in_pixels = needle in b.tobytes()
    print(f"¿'{args.needle}' aparece en claro? en el fichero: {'SÍ' if in_file else 'no'}, "
          f"en los píxeles: {'SÍ' if in_pixels else 'no'}")

    Image.fromarray((changed.any(axis=2) * 255).astype(np.uint8)).save(args.out)
    print(f"Guardada {args.out} (en blanco, los píxeles donde se ocultaron bits)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
