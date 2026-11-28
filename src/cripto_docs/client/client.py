"""Cliente: une login, keystore, sobre, esteganografía, PKI y buzón.

Es el único módulo que conoce todas las piezas. No hace criptografía propia.
"""
from dataclasses import dataclass
from pathlib import Path

from cripto_docs import config
from cripto_docs.crypto import envelope, keystore
from cripto_docs.exceptions import (CryptoDocsError, DecryptionError, InvalidInputError,
                                    MailboxError, StegoError)
from cripto_docs.logging_setup import get_logger
from cripto_docs.mailbox.mailbox import Mailbox
from cripto_docs.mailbox.replay import ReplayGuard
from cripto_docs.pki import validation
from cripto_docs.pki.ca import CertificateAuthority, Purpose, create_csr
from cripto_docs.stego import lsb
from cripto_docs.users import service as users
from cripto_docs.users.policy import validate_password, validate_username

log = get_logger(__name__)


@dataclass(frozen=True)
class Workspace:
    """Dónde guarda cada cosa el programa (un solo directorio raíz)."""

    root: Path = config.DATA_DIR

    @property
    def users_db(self) -> Path:
        return Path(self.root) / "users.db"

    @property
    def ca_dir(self) -> Path:
        return Path(self.root) / "ca"

    @property
    def keystore_dir(self) -> Path:
        return Path(self.root) / "keystores"

    @property
    def mailbox_dir(self) -> Path:
        return Path(self.root) / "mailbox"

    @property
    def replay_db(self) -> Path:
        return Path(self.root) / "replay.db"

    def keystore_path(self, username: str) -> Path:
        validate_username(username)  # evita rutas raras: solo [A-Za-z0-9_.-]
        return self.keystore_dir / f"{username}.json"


@dataclass(frozen=True)
class Received:
    header: envelope.Header
    plaintext: bytes
    mailbox_name: str


@dataclass(frozen=True)
class Rejected:
    mailbox_name: str
    reason: str


@dataclass(frozen=True)
class ReceiveResult:
    messages: list
    rejected: list


def init_ca(ws: Workspace, ca_passphrase: str) -> None:
    validate_password(ca_passphrase)  # misma política que las contraseñas
    CertificateAuthority.create(ws.ca_dir, ca_passphrase)

def refresh_crl(ws: Workspace, ca_passphrase: str) -> None:
    """Reemite la CRL con fechas nuevas. Sin una CRL vigente no se acepta ningún certificado."""
    CertificateAuthority.load(ws.ca_dir, ca_passphrase).refresh_crl()
    log.info("CRL reemitida (válida %d días más)", config.CRL_VALIDITY_DAYS)


def register_user(ws: Workspace, username: str, password: str, ca_passphrase: str) -> None:
    """Alta completa: cuenta, dos pares RSA cifrados y dos certificados emitidos por la CA."""
    validate_username(username)
    ca = CertificateAuthority.load(ws.ca_dir, ca_passphrase)  # falla pronto si no hay CA o la frase es mala
    users.register(username, password, ws.users_db)
    session = users.login(username, password, ws.users_db)
    keys = keystore.create(ws.keystore_path(username), username, session.keystore_key)
    for purpose, key in ((Purpose.SIGN, keys.sign_private), (Purpose.ENCRYPT, keys.enc_private)):
        ca.issue_user_certificate(username, purpose, create_csr(username, key))
    log.info("usuario '%s' dado de alta con 2 certificados", username)


def send(ws: Workspace, sender: str, password: str, recipient: str,
         document: bytes, cover_png: bytes) -> str:
    """Cifra, firma y oculta el documento en `cover_png`; deja la imagen en el buzón."""
    session = users.login(sender, password, ws.users_db)
    keys = keystore.unlock(ws.keystore_path(sender), session.keystore_key, expected_username=sender)
    # La clave pública del destinatario solo se usa si su certificado pasa TODA la validación.
    recipient_pub = validation.load_and_validate(ws.ca_dir, recipient, Purpose.ENCRYPT)
    sealed = envelope.seal(document, sender, recipient, keys.sign_private, recipient_pub)
    stego_png = lsb.hide(cover_png, sealed.wrapped_key, sealed.body, sealed.dek)
    name = Mailbox(ws.mailbox_dir).drop(stego_png)
    log.info("%s -> %s: documento de %d B oculto en %s", sender, recipient, len(document), name)
    return name


def receive(ws: Workspace, username: str, password: str, *, delete: bool = True) -> ReceiveResult:
    """Recorre el buzón y entrega solo lo que es para `username` y verifica por completo."""
    session = users.login(username, password, ws.users_db)
    keys = keystore.unlock(ws.keystore_path(username), session.keystore_key, expected_username=username)
    box = Mailbox(ws.mailbox_dir)
    guard = ReplayGuard(ws.replay_db)
    messages, rejected = [], []

    for name in box.names():
        # 1) ¿Es para mí? Solo mi clave privada de cifrado puede abrir la clave envuelta.
        try:
            png = box.read(name)
            wrapped = lsb.extract_wrapped_key(png)
            dek = envelope.unwrap_dek(keys.enc_private, wrapped)
        except (StegoError, DecryptionError, MailboxError, InvalidInputError):
            log.debug("%s: no es para %s (o no es un sobre)", name, username)
            continue

        # 2) Es para mí: a partir de aquí cualquier fallo es un rechazo explícito.
        try:
            body = lsb.extract_body(png, dek)
            header = envelope.peek_header(body)  # sin verificar: solo para saber a quién validar
            sender_pub = validation.load_and_validate(ws.ca_dir, header.sender, Purpose.SIGN)
            header, plaintext = envelope.open_envelope(wrapped, body, dek, sender_pub, username)
            guard.register(header.msg_id, header.timestamp)  # solo tras verificar todo
        except CryptoDocsError as exc:
            log.warning("%s rechazado: %s", name, exc)
            rejected.append(Rejected(name, str(exc)))
            continue

        messages.append(Received(header, plaintext, name))
        if delete:
            box.remove(name)
    return ReceiveResult(messages, rejected)
