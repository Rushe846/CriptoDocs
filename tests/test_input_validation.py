"""Validación de entradas: nombres raros, tamaños y vacíos (Fase 6)."""
import io

import numpy as np
import pytest
from PIL import Image

from cripto_docs import cli, config
from cripto_docs.client import client
from cripto_docs.crypto import asymmetric, envelope
from cripto_docs.exceptions import (CapacityError, CryptoDocsError, ExtractionError,
                                    InvalidInputError, MailboxError, MalformedEnvelopeError,
                                    UnsupportedImageError)
from cripto_docs.mailbox.mailbox import MAX_IMAGE_BYTES, Mailbox
from cripto_docs.mailbox.replay import ReplayGuard
from cripto_docs.stego import lsb

CA_PASS = "frase-de-la-ca-muy-larga-1"
PW = "clave-de-alice-bastante-larga"
WEIRD_NAMES = ["", "ab", "x" * 33, "../alice", "..", "a/b", "a\\b", "alice\n", "ali ce", "ali\x00ce",
               "álvaro", "名前名前", "alice;DROP TABLE users", "' OR 1=1 --", "<script>", "CON:", "%2e%2e%2f"]


def png(pixels: np.ndarray, mode: str | None = None) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(pixels, mode).save(buf, format="PNG")
    return buf.getvalue()


def noise(size=300, seed=5) -> bytes:
    return png(np.random.default_rng(seed).integers(0, 256, (size, size, 3), dtype=np.uint8))


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    ws = client.Workspace(tmp_path_factory.mktemp("validacion"))
    client.init_ca(ws, CA_PASS)
    client.register_user(ws, "alice", PW, CA_PASS)
    client.register_user(ws, "bob", "clave-de-bob-bastante-larga", CA_PASS)
    return ws


@pytest.fixture(scope="module")
def keys():
    return asymmetric.generate_rsa_keypair(), asymmetric.generate_rsa_keypair()  # firma de A, cifrado de B


# ---------------------------------------------------------------- nombres raros

@pytest.mark.parametrize("name", WEIRD_NAMES)
def test_el_keystore_no_acepta_nombres_que_salgan_de_su_carpeta(world, name):
    with pytest.raises(InvalidInputError):
        world.keystore_path(name)


@pytest.mark.parametrize("name", WEIRD_NAMES)
def test_registro_con_nombres_raros(world, name):
    with pytest.raises(InvalidInputError):
        client.register_user(world, name, "clave-valida-bastante-larga", CA_PASS)
    assert not any(p.name.startswith("..") for p in world.keystore_dir.iterdir())


@pytest.mark.parametrize("name", WEIRD_NAMES)
def test_el_sobre_no_se_sella_para_nombres_raros(keys, name):
    sign, enc = keys
    with pytest.raises(InvalidInputError):
        envelope.seal(b"x", name, "bob", sign, enc.public_key())
    with pytest.raises(InvalidInputError):
        envelope.seal(b"x", "alice", name, sign, enc.public_key())


@pytest.mark.parametrize("name", ["../../etc/passwd", "bob/../alice", "", "x" * 40])
def test_enviar_a_un_destinatario_raro_falla_sin_tocar_el_disco(world, name):
    before = set(world.root.rglob("*"))
    with pytest.raises(CryptoDocsError):
        client.send(world, "alice", PW, name, b"hola", noise())
    assert set(world.root.rglob("*")) == before


@pytest.mark.parametrize("name", ["../x.png", "..\\x.png", "/etc/passwd", "a.png.exe", "x.PNG", "", ".png",
                                  "a" * 65 + ".png", "a/b.png", "a\x00.png", None, 7])
def test_el_buzon_rechaza_nombres_fuera_de_su_patron(tmp_path, name):
    box = Mailbox(tmp_path / "buzon")
    for operation in (box.read, box.remove):
        with pytest.raises(InvalidInputError):
            operation(name)


def test_el_buzon_ignora_ficheros_ajenos(tmp_path):
    box = Mailbox(tmp_path / "buzon")
    (box.directory / "notas.txt").write_text("hola")
    (box.directory / "subcarpeta.png").mkdir()
    (box.directory / "valida.png").write_bytes(b"no es un png")
    assert box.names() == ["valida.png"]


def test_el_buzon_lee_un_fichero_que_no_existe(tmp_path):
    with pytest.raises(MailboxError):
        Mailbox(tmp_path).read("abcdef0123456789.png")


# ---------------------------------------------------------------- tamaños

def test_documento_demasiado_grande(keys):
    sign, enc = keys
    with pytest.raises(InvalidInputError):
        envelope.seal(b"x" * (config.MAX_PLAINTEXT_BYTES + 1), "alice", "bob", sign, enc.public_key())


def test_documento_justo_en_el_limite(keys):
    sign, enc = keys
    sealed = envelope.seal(b"x" * config.MAX_PLAINTEXT_BYTES, "alice", "bob", sign, enc.public_key())
    header, plaintext = envelope.open_envelope(sealed.wrapped_key, sealed.body, sealed.dek,
                                               sign.public_key(), "bob")
    assert len(plaintext) == config.MAX_PLAINTEXT_BYTES


def test_cli_rechaza_un_documento_demasiado_grande(tmp_path, capsys):
    big = tmp_path / "grande.bin"
    with open(big, "wb") as fh:
        fh.truncate(config.MAX_PLAINTEXT_BYTES + 1)  # fichero disperso: no ocupa disco
    cover = tmp_path / "c.png"
    cover.write_bytes(noise())
    rc = cli.main(["--root", str(tmp_path / "d"), "send", "--from", "alice", "--to", "bob",
                   "--file", str(big), "--cover", str(cover)])
    assert rc == 1
    assert "demasiado grande" in capsys.readouterr().err


def test_cli_rechaza_una_imagen_demasiado_grande(tmp_path, capsys):
    doc = tmp_path / "d.txt"
    doc.write_text("hola")
    cover = tmp_path / "c.png"
    with open(cover, "wb") as fh:
        fh.truncate(32 * 1024 * 1024 + 1)
    rc = cli.main(["--root", str(tmp_path / "d"), "send", "--from", "alice", "--to", "bob",
                   "--file", str(doc), "--cover", str(cover)])
    assert rc == 1
    assert "demasiado grande" in capsys.readouterr().err


def test_cli_con_ficheros_que_no_existen(tmp_path, capsys):
    rc = cli.main(["--root", str(tmp_path), "send", "--from", "alice", "--to", "bob",
                   "--file", str(tmp_path / "nada.txt"), "--cover", str(tmp_path / "nada.png")])
    assert rc == 1
    assert "Error" in capsys.readouterr().err


def test_el_buzon_rechaza_imagenes_enormes(tmp_path):
    with pytest.raises(InvalidInputError):
        Mailbox(tmp_path).drop(b"\x00" * (MAX_IMAGE_BYTES + 1))


def test_el_buzon_rechaza_en_lectura_un_fichero_enorme(tmp_path):
    box = Mailbox(tmp_path)
    with open(box.directory / "grande.png", "wb") as fh:
        fh.truncate(MAX_IMAGE_BYTES + 1)
    with pytest.raises(InvalidInputError):
        box.read("grande.png")


def test_imagen_con_demasiados_pixeles(world):
    """Un PNG pequeño en disco que al descomprimir ocupa cientos de MB (bomba de descompresión)."""
    side = 5000  # 25 Mpx > STEGO_MAX_PIXELS; en modo "1" el fichero pesa unos KB
    bomb = png(np.zeros((side, side), dtype=bool), "1")
    assert len(bomb) < 1_000_000
    with pytest.raises(UnsupportedImageError):
        lsb.load_png(bomb)


def test_imagen_con_cientos_de_millones_de_pixeles_la_corta_pillow():
    side = 20_000  # 400 Mpx: Pillow lanza DecompressionBombError y lo traducimos
    buf = io.BytesIO()
    Image.new("1", (side, side)).save(buf, format="PNG")  # sin crear un array de 400 MB en memoria
    bomb = buf.getvalue()
    with pytest.raises(UnsupportedImageError):
        lsb.load_png(bomb)


def test_imagen_demasiado_pequena_para_el_sobre():
    tiny = png(np.zeros((8, 8, 3), dtype=np.uint8))
    with pytest.raises(CapacityError):
        lsb.hide(tiny, bytes(config.RSA_BLOCK_BYTES), b"x", bytes(32))
    with pytest.raises(ExtractionError):
        lsb.extract_wrapped_key(tiny)
    with pytest.raises(ExtractionError):
        lsb.extract_body(tiny, bytes(32))


def test_mensaje_que_no_cabe_por_el_limite_de_ocupacion():
    cover = noise(size=64)  # 12 288 valores: el 25 % no llega ni a la clave envuelta
    with pytest.raises(CapacityError):
        lsb.hide(cover, bytes(config.RSA_BLOCK_BYTES), b"", bytes(32))


# ---------------------------------------------------------------- vacíos y basura

def test_documento_vacio_se_cifra_y_se_recupera(keys):
    sign, enc = keys
    sealed = envelope.seal(b"", "alice", "bob", sign, enc.public_key())
    _, plaintext = envelope.open_envelope(sealed.wrapped_key, sealed.body, sealed.dek,
                                          sign.public_key(), "bob")
    assert plaintext == b""


@pytest.mark.parametrize("data", [b"", b"\x89PNG\r\n\x1a\n", b"\x89PNG\r\n\x1a\n" + b"\x00" * 50,
                                  b"GIF89a" + b"\x00" * 50, b"\xff\xd8\xff\xe0" + b"\x00" * 50])
def test_imagen_vacia_truncada_o_de_otro_formato(data):
    with pytest.raises(UnsupportedImageError):
        lsb.load_png(data)


def test_png_truncado_a_la_mitad():
    data = noise()
    with pytest.raises(UnsupportedImageError):
        lsb.load_png(data[: len(data) // 2])


def test_jpeg_con_nombre_de_png():
    buf = io.BytesIO()
    Image.fromarray(np.zeros((100, 100, 3), dtype=np.uint8)).save(buf, format="JPEG")
    with pytest.raises(UnsupportedImageError):
        lsb.load_png(buf.getvalue())


@pytest.mark.parametrize("wrapped, dek", [(b"", bytes(32)), (bytes(383), bytes(32)), (bytes(385), bytes(32)),
                                          (bytes(384), b""), (bytes(384), bytes(16)), (bytes(384), bytes(33))])
def test_hide_comprueba_tamanos_de_clave_envuelta_y_dek(wrapped, dek):
    with pytest.raises(InvalidInputError):
        lsb.hide(noise(), wrapped, b"x", dek)


def test_extract_body_con_dek_de_tamano_incorrecto():
    with pytest.raises(InvalidInputError):
        lsb.extract_body(noise(), b"")


@pytest.mark.parametrize("body", [b"", b"CDE1", b"CDE1\x01" + b"\x00" * 10, b"XXXX" + b"\x00" * 600,
                                  b"\x00" * 1000])
def test_sobre_vacio_truncado_o_con_basura(body):
    with pytest.raises(MalformedEnvelopeError):
        envelope.peek_header(body)


@pytest.mark.parametrize("wrapped", [b"", bytes(10), bytes(config.RSA_BLOCK_BYTES + 1)])
def test_clave_envuelta_de_tamano_incorrecto(keys, wrapped):
    _, enc = keys
    with pytest.raises(MalformedEnvelopeError):
        envelope.unwrap_dek(enc, wrapped)


@pytest.mark.parametrize("msg_id", [b"", b"x" * 15, b"x" * 17, "x" * 16, None])
def test_replay_guard_exige_ids_de_128_bit(tmp_path, msg_id):
    with pytest.raises(InvalidInputError):
        ReplayGuard(tmp_path / "replay.db").register(msg_id, 1_800_000_000)


def test_buzon_vacio_no_da_error(world):
    for f in world.mailbox_dir.glob("*"):
        f.unlink()
    result = client.receive(world, "bob", "clave-de-bob-bastante-larga")
    assert result.messages == [] and result.rejected == []


def test_buzon_con_basura_no_rompe_la_recepcion(world):
    box = Mailbox(world.mailbox_dir)
    for f in world.mailbox_dir.glob("*"):
        f.unlink()
    box.drop(b"\x00" * 100)
    box.drop(b"\x89PNG\r\n\x1a\n" + b"basura")
    box.drop(noise())  # PNG válido, pero sin ningún mensaje para bob
    result = client.receive(world, "bob", "clave-de-bob-bastante-larga")
    assert result.messages == []
    assert len(box.names()) == 3  # no se borra nada que no sea para él
