"""Pruebas de extremo a extremo y ataques (lo que va a la memoria).

Cada usuario nuevo cuesta unos segundos (scrypt + 2 claves RSA-3072), así que el
mundo se crea una sola vez por módulo y cada test parte de un buzón vacío.
"""
import io
import datetime as dt

import numpy as np
import pytest
from PIL import Image

from cripto_docs.client import client
from cripto_docs.crypto import envelope, keystore
from cripto_docs.exceptions import (AuthenticationError, CapacityError,
                                    CertificateRevokedError, UnsupportedImageError)
from cripto_docs.mailbox.mailbox import Mailbox
from cripto_docs.pki import validation
from cripto_docs.pki.ca import CertificateAuthority, Purpose, load_user_certificate
from cripto_docs.stego import lsb
from cripto_docs.users import service as users
from cripto_docs import config
from cripto_docs.exceptions import CertificateError
from cripto_docs.pki import ca as ca_module
from cripto_docs.pki import revocation

CA_PASS = "frase-de-la-ca-muy-larga-1"
PASSWORDS = {name: f"clave-de-{name}-bastante-larga" for name in ("alice", "bob", "mallory", "carol")}


def png(pixels: np.ndarray) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(pixels).save(buf, format="PNG")
    return buf.getvalue()


def cover(size: int = 300) -> bytes:
    rng = np.random.default_rng(7)
    return png(rng.integers(0, 256, (size, size, 3), dtype=np.uint8))


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    ws = client.Workspace(tmp_path_factory.mktemp("cripto"))
    client.init_ca(ws, CA_PASS)
    for name, password in PASSWORDS.items():
        client.register_user(ws, name, password, CA_PASS)
    return ws


@pytest.fixture
def ws(world):
    for f in world.mailbox_dir.glob("*"):
        f.unlink()
    return world


def test_flujo_completo(ws):
    doc = b"Informe confidencial: 42"
    client.send(ws, "alice", PASSWORDS["alice"], "bob", doc, cover())
    result = client.receive(ws, "bob", PASSWORDS["bob"])
    assert [m.plaintext for m in result.messages] == [doc]
    assert result.messages[0].header.sender == "alice"
    assert result.rejected == []
    assert Mailbox(ws.mailbox_dir).names() == []  # lo recibido se borra del buzón


def test_un_mensaje_para_bob_no_lo_lee_otro_usuario(ws):
    client.send(ws, "alice", PASSWORDS["alice"], "bob", b"solo para bob", cover())
    other = client.receive(ws, "mallory", PASSWORDS["mallory"])
    assert other.messages == [] and other.rejected == []
    assert len(Mailbox(ws.mailbox_dir).names()) == 1  # sigue ahí
    assert len(client.receive(ws, "bob", PASSWORDS["bob"]).messages) == 1


def test_replay_se_rechaza(ws):
    name = client.send(ws, "alice", PASSWORDS["alice"], "bob", b"orden de pago", cover())
    box = Mailbox(ws.mailbox_dir)
    copia = box.read(name)  # el atacante copia la imagen del buzón público
    assert len(client.receive(ws, "bob", PASSWORDS["bob"]).messages) == 1
    box.drop(copia)  # y la vuelve a dejar
    second = client.receive(ws, "bob", PASSWORDS["bob"])
    assert second.messages == []
    assert len(second.rejected) == 1


def test_suplantacion_con_certificado_valido_de_otro_usuario(ws):
    """Mallory tiene un certificado válido de la CA, pero firma como si fuera alice."""
    session = users.login("mallory", PASSWORDS["mallory"], ws.users_db)
    mkeys = keystore.unlock(ws.keystore_path("mallory"), session.keystore_key)
    bob_pub = validation.load_and_validate(ws.ca_dir, "bob", Purpose.ENCRYPT)
    sealed = envelope.seal(b"transfiere todo", "alice", "bob", mkeys.sign_private, bob_pub)
    Mailbox(ws.mailbox_dir).drop(lsb.hide(cover(), sealed.wrapped_key, sealed.body, sealed.dek))
    result = client.receive(ws, "bob", PASSWORDS["bob"])
    assert result.messages == []
    assert len(result.rejected) == 1


def test_png_alterado_no_se_entrega(ws):
    name = client.send(ws, "alice", PASSWORDS["alice"], "bob", b"hola", cover())
    pixels = lsb.load_png(Mailbox(ws.mailbox_dir).read(name))
    flat = pixels.ravel()
    idx = np.random.default_rng(3).choice(flat.size, size=flat.size // 20, replace=False)
    flat[idx] = flat[idx] ^ 1  # invierte el bit bajo del 5 % de los valores
    (ws.mailbox_dir / name).write_bytes(png(pixels))
    assert client.receive(ws, "bob", PASSWORDS["bob"]).messages == []


def test_mensaje_que_no_cabe(ws):
    with pytest.raises(CapacityError):
        client.send(ws, "alice", PASSWORDS["alice"], "bob", b"x" * 500, cover(size=32))


def test_jpeg_en_vez_de_png(ws):
    buf = io.BytesIO()
    Image.fromarray(np.zeros((300, 300, 3), dtype=np.uint8)).save(buf, format="JPEG")
    with pytest.raises(UnsupportedImageError):
        client.send(ws, "alice", PASSWORDS["alice"], "bob", b"hola", buf.getvalue())


def test_contrasena_incorrecta(ws):
    with pytest.raises(AuthenticationError):
        client.send(ws, "alice", "contraseña-equivocada-123", "bob", b"hola", cover())


def test_no_se_envia_a_un_certificado_revocado(ws):
    """Va el último: revoca el certificado de cifrado de carol."""
    ca = CertificateAuthority.load(ws.ca_dir, CA_PASS)
    ca.revoke(load_user_certificate(ws.ca_dir, "carol", Purpose.ENCRYPT))
    with pytest.raises(CertificateRevokedError):
        client.send(ws, "alice", PASSWORDS["alice"], "carol", b"hola", cover())

def test_una_crl_caducada_se_rechaza_y_refresh_la_renueva(tmp_path):
    """La CRL vale 7 días; caducada, la validación falla cerrado hasta que se reemite."""
    ca_dir = tmp_path / "ca"
    ca = CertificateAuthority.create(ca_dir, CA_PASS)
    futuro = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=config.CRL_VALIDITY_DAYS + 1)
    with pytest.raises(CertificateError):
        revocation.verify_crl(ca_module.load_crl(ca_dir), ca.certificate, futuro)
    ca.refresh_crl(now=futuro)
    revocation.verify_crl(ca_module.load_crl(ca_dir), ca.certificate, futuro)