"""La CLI deduce la extensión del fichero recibido a partir del contenido, nunca del emisor."""
import io

import numpy as np
import pytest
from PIL import Image

from cripto_docs import cli
from cripto_docs.client import client

CA_PASS = "frase-de-la-ca-muy-larga-1"
PASSWORDS = {"alice": "clave-de-alice-bastante-larga", "bob": "clave-de-bob-bastante-larga"}

PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n" + bytes(range(128, 256))


@pytest.mark.parametrize("data, ext", [
    (PDF, ".pdf"),
    (b"\x89PNG\r\n\x1a\n" + b"\x00" * 20, ".png"),
    (b"\xff\xd8\xff\xe0" + b"\x00" * 20, ".jpg"),
    (b"GIF89a" + b"\x00" * 20, ".gif"),
    (b"PK\x03\x04" + b"\x00" * 20, ".zip"),
    ("Informe confidencial: ñandú\ncon tabulador\t y retorno\r\n".encode(), ".txt"),
    (b"", ".bin"),
    (b"\x00\x01\x02 binario cualquiera", ".bin"),
    (b"\xff\xfe\xfd no es utf-8", ".bin"),
    (b"%PDF", ".txt"),  # sin el guion no es la firma de un PDF: es texto
])
def test_extension_segun_el_contenido(data, ext):
    assert cli.guess_extension(data) == ext


def test_la_extension_es_siempre_de_la_lista_fija():
    """Nada del contenido (ni de ningún nombre) se cuela en la extensión: no hay rutas ni barras."""
    for data in (b"%PDF-../../x", b"../../etc/passwd", b"\x00" + b"/" * 50, b"a.png/../../b"):
        assert cli.guess_extension(data) in {".pdf", ".png", ".jpg", ".gif", ".zip", ".txt", ".bin"}


@pytest.fixture(scope="module")
def ws(tmp_path_factory):
    ws = client.Workspace(tmp_path_factory.mktemp("cli"))
    client.init_ca(ws, CA_PASS)
    for name, password in PASSWORDS.items():
        client.register_user(ws, name, password, CA_PASS)
    return ws


def test_receive_guarda_el_pdf_con_extension_pdf(ws, tmp_path, monkeypatch):
    def fake_getpass(prompt):
        return PASSWORDS["alice" if "alice" in prompt else "bob"]

    monkeypatch.setattr(cli.getpass, "getpass", fake_getpass)
    buf = io.BytesIO()
    Image.fromarray(np.random.default_rng(2).integers(0, 256, (200, 200, 3), dtype=np.uint8)).save(buf, "PNG")
    doc, cover = tmp_path / "informe.pdf", tmp_path / "portada.png"
    doc.write_bytes(PDF)
    cover.write_bytes(buf.getvalue())
    root = ["--root", str(ws.root)]

    assert cli.main(root + ["send", "--from", "alice", "--to", "bob", "--file", str(doc), "--cover", str(cover)]) == 0
    assert cli.main(root + ["receive", "--user", "bob", "--out", str(tmp_path / "rec")]) == 0

    saved = list((tmp_path / "rec").iterdir())
    assert len(saved) == 1 and saved[0].suffix == ".pdf" and saved[0].name.startswith("alice_")
    assert saved[0].read_bytes() == PDF
