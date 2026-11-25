"""Métricas para la memoria: PSNR y chi-cuadrado de pares de valores (Westfeld-Pfitzmann)."""
import math

import numpy as np


def psnr(original: np.ndarray, modified: np.ndarray) -> float:
    """Relación señal-ruido en dB. Más de ~40 dB: cambio imperceptible."""
    mse = np.mean((original.astype(np.float64) - modified.astype(np.float64)) ** 2)
    return math.inf if mse == 0 else 10 * math.log10(255**2 / mse)


def chi_square_pairs(pixels: np.ndarray) -> tuple[float, int, float]:
    """Devuelve (chi2, grados de libertad, p).

    p cercano a 1: los pares (2k, 2k+1) están igualados, típico de LSB replacement.
    p cercano a 0: histograma natural. El p-valor usa la aproximación de Wilson-Hilferty.
    """
    hist = np.bincount(pixels.ravel(), minlength=256).astype(np.float64)
    even, odd = hist[0::2], hist[1::2]
    expected = (even + odd) / 2
    mask = expected >= 5
    k = int(mask.sum()) - 1
    if k < 1:
        return 0.0, 0, float("nan")
    chi2 = float(np.sum((even[mask] - expected[mask]) ** 2 / expected[mask]))
    z = ((chi2 / k) ** (1 / 3) - (1 - 2 / (9 * k))) / math.sqrt(2 / (9 * k))
    return chi2, k, 0.5 * math.erfc(z / math.sqrt(2))