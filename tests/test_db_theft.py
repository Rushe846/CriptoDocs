"""Robo de la BD y del keystore + ataque de diccionario (Fase 6, ataque 3 de la memoria).

Usa el mismo código de ataque que scripts/dictionary_attack_demo.py.
"""
import importlib.util
from pathlib import Path

import pytest

from cripto_docs import config
from cripto_docs.crypto import asymmetric, keystore
from cripto_docs.crypto.passwords import check_password
from cripto_docs.exceptions import KeystoreError
from cripto_docs.users import db
from cripto_docs.users import service as users

_spec = importlib.util.spec_from_file_location(
    "dictionary_attack_demo", Path(__file__).resolve().parents[1] / "scripts" / "dictionary_attack_demo.py")
demo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(demo)

DICTIONARY = config.PROJECT_ROOT / "diccionario.txt"


@pytest.fixture(scope="module")
def candidates():
    found = demo.candidate_passwords(DICTIONARY, "2024")
    assert len(found) > 50_000, "diccionario.txt está vacío: copia el de la P1"
    return found


@pytest.fixture(scope="module")
def stolen(tmp_path_factory, candidates):
    """Lo que se lleva el atacante: users.db y keystores/victima.json (contraseña débil pero admitida)."""
    root = tmp_path_factory.mktemp("robo")
    password = candidates[3]
    db_path = root / "users.db"
    users.register("victima", password, db_path)
    session = users.login("victima", password, db_path)
    keys = keystore.create(root / "victima.json", "victima", session.keystore_key)
    return root, password, keys


def test_la_contrasena_debil_pero_admitida_cae_con_diccionario(stolen, candidates):
    root, password, _ = stolen
    row = db.get_user(root / "users.db", "victima")
    found, tried, _ = demo.crack(row.salt, row.verifier, candidates, limit=10)
    assert found == password and tried == 4


def test_una_contrasena_fuera_del_diccionario_no_cae(stolen, candidates):
    root, _, _ = stolen
    row = db.get_user(root / "users.db", "victima")
    found, tried, _ = demo.crack(row.salt, row.verifier, candidates, limit=3)  # las 3 primeras no son la buena
    assert found is None and tried == 3


def test_el_verificador_robado_no_abre_el_keystore(stolen):
    root, _, _ = stolen
    row = db.get_user(root / "users.db", "victima")
    with pytest.raises(KeystoreError):
        keystore.unlock(root / "victima.json", row.verifier, expected_username="victima")


def test_el_keystore_robado_no_contiene_las_claves_en_claro(stolen):
    root, _, keys = stolen
    raw = (root / "victima.json").read_bytes()
    der = asymmetric.private_key_to_der(keys.sign_private)
    assert der not in raw
    assert der[:64].hex().encode() not in raw
    import base64
    assert base64.b64encode(der)[:80] not in raw


def test_sin_la_clave_no_se_abre_el_keystore(stolen):
    root, _, _ = stolen
    for key in (bytes(32), b"\x01" * 32):
        with pytest.raises(KeystoreError):
            keystore.unlock(root / "victima.json", key, expected_username="victima")


def test_una_vez_rota_la_contrasena_se_abre_el_keystore_limite_conocido(stolen):
    """No es un fallo de diseño sino el límite: la contraseña elegida es el eslabón débil."""
    root, password, keys = stolen
    row = db.get_user(root / "users.db", "victima")
    opened = keystore.unlock(root / "victima.json", check_password(password, row.salt, row.verifier),
                             expected_username="victima")
    assert opened.sign_private.private_numbers() == keys.sign_private.private_numbers()


def test_el_coste_por_intento_es_el_de_scrypt(stolen, candidates):
    """Con N=2^17 un intento no baja de ~0,1 s; con SHA-256 serían microsegundos."""
    root, _, _ = stolen
    row = db.get_user(root / "users.db", "victima")
    _, tried, elapsed = demo.crack(row.salt, row.verifier, candidates, limit=2)
    assert elapsed / tried > 0.05
