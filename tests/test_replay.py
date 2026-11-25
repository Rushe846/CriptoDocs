import os

import pytest

from cripto_docs import config
from cripto_docs.exceptions import InvalidInputError, MailboxError, ReplayError
from cripto_docs.mailbox.mailbox import Mailbox
from cripto_docs.mailbox.replay import ReplayGuard

NOW = 1_800_000_000


def test_id_repetido_se_rechaza(tmp_path):
    guard = ReplayGuard(tmp_path / "r.db")
    mid = os.urandom(16)
    guard.register(mid, NOW, now=NOW)
    with pytest.raises(ReplayError):
        guard.register(mid, NOW, now=NOW + 5)


def test_ids_distintos_son_validos(tmp_path):
    guard = ReplayGuard(tmp_path / "r.db")
    guard.register(os.urandom(16), NOW, now=NOW)
    guard.register(os.urandom(16), NOW, now=NOW)


def test_los_ids_antiguos_se_borran(tmp_path):
    guard = ReplayGuard(tmp_path / "r.db")
    mid = os.urandom(16)
    guard.register(mid, NOW, now=NOW)
    later = NOW + config.ENVELOPE_MAX_AGE_SECONDS + config.CLOCK_SKEW_SECONDS + 10
    guard.register(mid, NOW, now=later)  # ya purgado; open_envelope lo rechazaría por caducado


def test_el_registro_persiste_entre_instancias(tmp_path):
    mid = os.urandom(16)
    ReplayGuard(tmp_path / "r.db").register(mid, NOW, now=NOW)
    with pytest.raises(ReplayError):
        ReplayGuard(tmp_path / "r.db").register(mid, NOW, now=NOW)


@pytest.mark.parametrize("bad", [b"", b"corto", os.urandom(17), "texto", None])
def test_id_de_tamano_incorrecto(tmp_path, bad):
    with pytest.raises(InvalidInputError):
        ReplayGuard(tmp_path / "r.db").register(bad, NOW, now=NOW)


def test_buzon_deposita_lista_lee_y_borra(tmp_path):
    box = Mailbox(tmp_path / "mb")
    name = box.drop(b"\x89PNG-falso")
    assert box.names() == [name]
    assert box.read(name) == b"\x89PNG-falso"
    box.remove(name)
    assert box.names() == []
    box.remove(name)  # borrar dos veces no falla


def test_buzon_nombres_aleatorios(tmp_path):
    box = Mailbox(tmp_path)
    assert box.drop(b"a") != box.drop(b"a")


@pytest.mark.parametrize("bad", ["../x.png", "..\\x.png", "/etc/passwd", "a.jpg", "", "a/b.png", None])
def test_buzon_rechaza_nombres_peligrosos(tmp_path, bad):
    with pytest.raises(InvalidInputError):
        Mailbox(tmp_path).read(bad)


def test_buzon_leer_inexistente(tmp_path):
    with pytest.raises(MailboxError):
        Mailbox(tmp_path).read("noexiste.png")


def test_buzon_ignora_ficheros_ajenos(tmp_path):
    box = Mailbox(tmp_path)
    (tmp_path / "notas.txt").write_text("hola")
    name = box.drop(b"x")
    assert box.names() == [name]


def test_buzon_rechaza_imagen_vacia(tmp_path):
    with pytest.raises(InvalidInputError):
        Mailbox(tmp_path).drop(b"")
