#!/usr/bin/env python3
"""Fase 6: ataque de diccionario contra nuestro almacén, y robo de la BD y del keystore.

Uso:   python scripts/dictionary_attack_demo.py [--guesses 12] [--suffix 2024]

Escenario: el atacante se lleva data/users.db y keystores/<usuario>.json (no el buzón, que ya es público).
  A) Referencia (la P1): contraseñas guardadas con SHA-256 sin sal -> se rompen todas en segundos.
  B) Nuestro almacén (scrypt N=2^17 + sal por usuario): coste real por intento y extrapolación al
     diccionario completo.
  C) Qué se lleva con cada robo: el verificador NO abre el keystore (HKDF con otro info), y una contraseña
     débil pero admitida por la política sí cae -> el límite honesto del sistema es la contraseña elegida.

El usuario "victima" usa <palabra del diccionario>+<sufijo>: cumple la política (>= 12 caracteres y no está
en el diccionario tal cual), pero un atacante con reglas simples la encuentra.
"""
import argparse
import hashlib
import logging
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Iterable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cripto_docs import config  # noqa: E402
from cripto_docs.crypto import keystore  # noqa: E402
from cripto_docs.crypto.passwords import check_password  # noqa: E402
from cripto_docs.exceptions import KeystoreError  # noqa: E402
from cripto_docs.users import db  # noqa: E402
from cripto_docs.users import service as users  # noqa: E402


def candidate_passwords(dictionary: Path, suffix: str) -> list[str]:
    """Reglas del atacante: palabra del diccionario + sufijo (solo las que pasarían la política)."""
    words = [w.strip() for w in dictionary.read_text(encoding="utf-8", errors="ignore").splitlines()]
    return [w + suffix for w in words if w and len(w + suffix) >= config.MIN_PASSWORD_LENGTH]


def crack(salt: bytes, verifier: bytes, candidates: Iterable[str],
          limit: Optional[int] = None) -> tuple[Optional[str], int, float]:
    """Prueba candidatas contra (sal, verificador) de la BD robada. -> (contraseña|None, intentos, segundos)."""
    start, tried = time.perf_counter(), 0
    for guess in candidates:
        if limit is not None and tried >= limit:
            break
        tried += 1
        if check_password(guess, salt, verifier) is not None:
            return guess, tried, time.perf_counter() - start
    return None, tried, time.perf_counter() - start


_ES = str.maketrans(",.", ".,")


def es(x: float, nd: int = 0) -> str:
    """Formato español: 1.234,5."""
    return f"{x:,.{nd}f}".translate(_ES)


def human(seconds: float) -> str:
    for unit, size in (("años", 365 * 86400), ("días", 86400), ("horas", 3600), ("min", 60)):
        if seconds >= size:
            return f"{es(seconds / size, 1)} {unit}"
    return f"{es(seconds, 1)} s"


def part_a(candidates: list[str]) -> float:
    """Referencia P1: SHA-256 sin sal. Peor caso: la contraseña es la última de la lista."""
    victim = candidates[-1]
    stolen = hashlib.sha256(victim.encode()).hexdigest()
    start = time.perf_counter()
    found = next((c for c in candidates if hashlib.sha256(c.encode()).hexdigest() == stolen), None)
    elapsed = time.perf_counter() - start
    rate = len(candidates) / elapsed
    print("A) Referencia: SHA-256 sin sal (lo que se rompió en la P1)")
    print(f"   {es(len(candidates))} candidatas en {es(elapsed, 2)} s ({es(rate)} intentos/s en una sola CPU) "
          f"-> encontrada: {found == victim}")
    return rate


def part_b(ws_dir: Path, candidates: list[str], guesses: int, sha_rate: float) -> tuple[str, float]:
    db_path = ws_dir / "users.db"
    victim_pw = candidates[guesses - 1]  # aparece a la altura de los intentos que nos podemos permitir en la demo
    users.register("victima", victim_pw, db_path)
    row = db.get_user(db_path, "victima")
    print("\nB) Nuestro almacén: scrypt "
          f"N=2^{config.SCRYPT_N.bit_length() - 1}, r={config.SCRYPT_R}, p={config.SCRYPT_P}, sal de {config.SALT_SIZE} B")
    found, tried, elapsed = crack(row.salt, row.verifier, candidates)
    per_guess = elapsed / tried
    print(f"   BD robada: la contraseña ('{found}') cae tras {tried} intentos en {es(elapsed, 1)} s "
          f"({es(1 / per_guess, 1)} intentos/s en una sola CPU)")
    total = per_guess * len(candidates)
    print(f"   Recorrer las {es(len(candidates))} candidatas costaría ~{human(total)} en una CPU, "
          f"{human(total / 8)} con 8 núcleos")
    print(f"   Frente al SHA-256 sin sal: {es(sha_rate * per_guess)} veces más lento por intento "
          "(y scrypt exige 128 MiB de RAM por intento, lo que frena GPUs y ASICs)")
    print("   Con sal por usuario, descifrar un hash no sirve para los demás y no hay tablas precalculadas.")
    return victim_pw, per_guess


def part_c(ws_dir: Path, victim_pw: str) -> None:
    db_path, ks_path = ws_dir / "users.db", ws_dir / "keystores" / "victima.json"
    session = users.login("victima", victim_pw, db_path)
    keys = keystore.create(ks_path, "victima", session.keystore_key)
    row = db.get_user(db_path, "victima")
    print("\nC) Robo de la BD y del keystore")
    try:
        keystore.unlock(ks_path, row.verifier, expected_username="victima")
        opened = True
    except KeystoreError:
        opened = False
    print(f"   Usar el verificador robado como clave del keystore: abre = {opened} "
          "(HKDF con otro 'info': el verificador no sirve para descifrar)")
    try:
        keystore.unlock(ks_path, os.urandom(32), expected_username="victima")
        opened = True
    except KeystoreError:
        opened = False
    print(f"   Probar una clave al azar: abre = {opened} (AES-256-GCM; clave de 256 bit, no se adivina)")
    found = check_password(victim_pw, row.salt, row.verifier)  # lo que obtiene el atacante tras crackear
    stolen = keystore.unlock(ks_path, found, expected_username="victima")
    print("   Tras romper la contraseña débil: keystore abierto = "
          f"{stolen.sign_private.private_numbers() == keys.sign_private.private_numbers()} "
          "-> el atacante firma como la víctima (hasta que la CA revoque sus certificados).")
    print("   Lo que NO consigue: las claves de los demás usuarios ni sus mensajes (solo lo dirigido a la víctima).")
    print("   Defensa: política (12+ caracteres, diccionario), scrypt, retardo en el login y revocar en la CRL.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--guesses", type=int, default=12, help="posición de la contraseña de la víctima (intentos de scrypt)")
    ap.add_argument("--suffix", default="2024", help="sufijo que añade la víctima a una palabra del diccionario")
    ap.add_argument("--dictionary", type=Path, default=config.DICTIONARY_PATH)
    args = ap.parse_args()
    logging.getLogger("cripto_docs").addHandler(logging.NullHandler())  # sin los avisos del propio código
    logging.getLogger("cripto_docs").setLevel(logging.CRITICAL)

    candidates = candidate_passwords(args.dictionary, args.suffix)
    if len(candidates) < args.guesses:
        print("diccionario vacío o demasiado corto: copia el de la P1 a diccionario.txt", file=sys.stderr)
        return 1
    print(f"Diccionario: {args.dictionary.name}, {es(len(candidates))} candidatas (palabra + '{args.suffix}')\n")
    sha_rate = part_a(candidates)
    with tempfile.TemporaryDirectory() as tmp:
        victim_pw, _ = part_b(Path(tmp), candidates, args.guesses, sha_rate)
        part_c(Path(tmp), victim_pw)
    return 0


if __name__ == "__main__":
    sys.exit(main())
