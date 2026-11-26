"""Registro y login (Fase 1): contraseña mala, usuario inexistente, retardo creciente."""
import sqlite3
import os
import pytest

from cripto_docs import config
from cripto_docs.exceptions import (AccountLockedError, AuthenticationError,
                                    InvalidInputError, UserExistsError, WeakPasswordError)
from cripto_docs.users import db
from cripto_docs.users import service as users

PW = "contraseña-de-alice-123"
BAD = "contraseña-equivocada-1"


class Clock:
    """Reloj controlable para probar el retardo sin esperar."""

    def __init__(self, monkeypatch, start=1_000_000.0):
        self.now = start
        monkeypatch.setattr(users.time, "time", lambda: self.now)


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "users.db"
    users.register("alice", PW, path)
    return path


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


def fail(db_path):
    with pytest.raises(AuthenticationError):
        users.login("alice", BAD, db_path)


def test_login_correcto(db_path):
    session = users.login("alice", PW, db_path)
    assert session.username == "alice"
    assert len(session.keystore_key) == 32
    assert users.login("alice", PW, db_path).keystore_key == session.keystore_key  # estable


def test_cada_usuario_tiene_su_propia_clave_de_keystore(db_path):
    users.register("bob", PW, db_path)  # misma contraseña: la sal distinta separa las claves
    assert users.login("bob", PW, db_path).keystore_key != users.login("alice", PW, db_path).keystore_key


def test_contrasena_incorrecta(db_path):
    with pytest.raises(AuthenticationError):
        users.login("alice", BAD, db_path)


def test_usuario_inexistente_da_el_mismo_error_que_contrasena_mala(db_path):
    with pytest.raises(AuthenticationError) as bad_pw:
        users.login("alice", BAD, db_path)
    with pytest.raises(AuthenticationError) as no_user:
        users.login("nadie", BAD, db_path)
    assert str(bad_pw.value) == str(no_user.value)  # no revela qué usuarios existen


def test_usuario_inexistente_tambien_gasta_un_scrypt(db_path, monkeypatch):
    """Si no hiciera el hash, el tiempo de respuesta delataría qué usuarios existen."""
    calls = []
    real = users.check_password
    monkeypatch.setattr(users, "check_password", lambda *a: calls.append(a) or real(*a))
    with pytest.raises(AuthenticationError):
        users.login("nadie", BAD, db_path)
    assert len(calls) == 1


@pytest.mark.parametrize("name, password", [(None, PW), ("alice", None), (b"alice", PW), ("alice", PW * 50),
                                            ("", ""), ("alice\x00", PW)])
def test_entradas_raras_en_login_son_error_generico(db_path, name, password):
    with pytest.raises(AuthenticationError):
        users.login(name, password, db_path)


def test_registro_duplicado(db_path):
    with pytest.raises(UserExistsError):
        users.register("alice", "otra-contraseña-larga-1", db_path)


def test_registro_rechaza_contrasena_debil_y_usuario_invalido(tmp_path):
    path = tmp_path / "users.db"
    with pytest.raises(WeakPasswordError):
        users.register("carol", "corta", path)
    with pytest.raises(InvalidInputError):
        users.register("../carol", PW, path)
    assert not path.exists() or db.get_user(path, "carol") is None


def test_inyeccion_sql_no_funciona(db_path):
    with pytest.raises(AuthenticationError):
        users.login("' OR '1'='1", BAD, db_path)
    with pytest.raises(AuthenticationError):
        users.login("alice' --", PW, db_path)
    users.login("alice", PW, db_path)  # la tabla sigue intacta


def test_bd_no_guarda_la_contrasena_ni_un_hash_sin_sal(db_path):
    row = db.get_user(db_path, "alice")
    assert len(row.salt) == config.SALT_SIZE
    raw = db_path.read_bytes()
    assert PW.encode() not in raw
    import hashlib
    assert hashlib.sha256(PW.encode()).digest() not in raw
    assert hashlib.sha256(PW.encode()).hexdigest().encode() not in raw

@pytest.mark.skipif(os.name != "posix", reason="los permisos 0600 son POSIX; en Windows no se aplican")
def test_permisos_de_la_bd(db_path):
    assert oct(db_path.stat().st_mode & 0o777) == "0o600"


def test_no_hay_retardo_en_los_primeros_fallos(db_path, clock):
    for _ in range(config.FAILS_BEFORE_DELAY - 1):
        fail(db_path)
    users.login("alice", PW, db_path)  # aún entra


def test_bloqueo_tras_varios_fallos_incluso_con_la_contrasena_buena(db_path, clock):
    for _ in range(config.FAILS_BEFORE_DELAY):
        fail(db_path)
    with pytest.raises(AccountLockedError) as exc:
        users.login("alice", PW, db_path)
    assert exc.value.seconds_left == config.BASE_DELAY_SECONDS


def test_el_bloqueo_expira(db_path, clock):
    for _ in range(config.FAILS_BEFORE_DELAY):
        fail(db_path)
    clock.now += config.BASE_DELAY_SECONDS + 1
    assert users.login("alice", PW, db_path).username == "alice"


def test_el_retardo_crece_de_forma_exponencial_hasta_un_maximo(db_path, clock):
    delays = []
    for _ in range(10):
        row = db.get_user(db_path, "alice")
        clock.now = max(clock.now, row.locked_until + 1)  # espera a que acabe el bloqueo anterior
        fail(db_path)
        delays.append(round(db.get_user(db_path, "alice").locked_until - clock.now))
    free = config.FAILS_BEFORE_DELAY - 1
    assert all(d < 0 for d in delays[:free])  # los primeros fallos no bloquean (locked_until = 0)
    assert delays[free:free + 4] == [2, 4, 8, 16]
    assert delays[-1] == config.MAX_DELAY_SECONDS  # tope


def test_login_correcto_reinicia_el_contador(db_path, clock):
    for _ in range(config.FAILS_BEFORE_DELAY - 1):
        fail(db_path)
    users.login("alice", PW, db_path)
    assert db.get_user(db_path, "alice").failed_attempts == 0
    for _ in range(config.FAILS_BEFORE_DELAY - 1):
        fail(db_path)
    users.login("alice", PW, db_path)  # sigue sin bloquearse


def test_intentos_durante_el_bloqueo_no_lo_alargan(db_path, clock):
    for _ in range(config.FAILS_BEFORE_DELAY):
        fail(db_path)
    before = db.get_user(db_path, "alice")
    with pytest.raises(AccountLockedError):
        users.login("alice", BAD, db_path)
    assert db.get_user(db_path, "alice") == before


def test_bd_corrupta_o_duplicada_a_nivel_sql(db_path):
    with pytest.raises(sqlite3.IntegrityError):
        db.create_user(db_path, "alice", b"s", b"v")
