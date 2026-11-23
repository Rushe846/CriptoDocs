"""Sobre seguro: cifrado híbrido autenticado + firma digital.

Piezas (separadas porque el módulo de esteganografía las oculta en sitios distintos):
  wrapped_key : DEK (clave AES-256 aleatoria del documento) cifrada con RSA-OAEP para el destinatario
                -> RSA_BLOCK_BYTES (384) bytes, indistinguibles de ruido
  body        : cabecera || len(4) || AES-GCM(nonce||ct||tag) || firma RSA-PSS (384 B)

Cabecera (big-endian):  "CDE1" | ver(1) | msg_id(16) | timestamp(8) | len+emisor | len+receptor

  * AES-GCM autentica como AAD  cabecera || wrapped_key: emisor, receptor, id, fecha y la clave
    envuelta quedan ligados al texto cifrado.
  * La firma RSA-PSS del emisor cubre  contexto || cabecera || wrapped_key || len || cifrado.
    Es "encrypt-then-sign": se verifica ANTES de descifrar, y al incluir al receptor en lo firmado
    el sobre no se puede redirigir a otro usuario ni cambiar su clave envuelta.
  * La DEK es nueva para cada documento, así que el par (clave, nonce) no se repite jamás.

Orden de uso al recibir:  peek_header -> (la aplicación valida el certificado del emisor)
                          -> unwrap_dek -> open_envelope.
"""
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Optional, Tuple

from cryptography.hazmat.primitives.asymmetric import rsa

from cripto_docs import config
from cripto_docs.exceptions import DecryptionError, MalformedEnvelopeError, MessageExpiredError, InvalidInputError
from cripto_docs.crypto import asymmetric, symmetric
from cripto_docs.logging_setup import get_logger
from cripto_docs.users.policy import validate_username

log = get_logger(__name__)

MAGIC = b"CDE1"
VERSION = 1
SIG_CONTEXT = b"cripto_docs/envelope-sig/v1"
MSG_ID_BYTES = 16
MIN_BLOB = config.GCM_NONCE_BYTES + config.GCM_TAG_BYTES


@dataclass(frozen=True)
class Header:
    msg_id: bytes
    timestamp: int
    sender: str
    recipient: str


@dataclass(frozen=True)
class SealedEnvelope:
    wrapped_key: bytes
    body: bytes
    dek: bytes = field(repr=False)  # la necesita el emisor para colocar los bits; no se almacena ni se muestra


@dataclass(frozen=True)
class _Parsed:
    header: Header
    header_bytes: bytes
    blob: bytes
    signature: bytes


def _check_name(name: str) -> bytes:
    validate_username(name)  # misma regla que el registro; el patrón es ASCII
    return name.encode("ascii")


def _pack_header(h: Header) -> bytes:
    s, r = _check_name(h.sender), _check_name(h.recipient)
    return MAGIC + bytes([VERSION]) + h.msg_id + struct.pack(">Q", h.timestamp) + bytes([len(s)]) + s + bytes([len(r)]) + r


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = bytes(data), 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise MalformedEnvelopeError("sobre truncado")
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk


def _parse(body: bytes) -> _Parsed:
    rd = _Reader(body)
    if rd.take(4) != MAGIC or rd.take(1)[0] != VERSION:
        raise MalformedEnvelopeError("no es un sobre CriptoDocs v1")
    msg_id = rd.take(MSG_ID_BYTES)
    (timestamp,) = struct.unpack(">Q", rd.take(8))
    try:
        sender = rd.take(rd.take(1)[0]).decode("ascii")
        recipient = rd.take(rd.take(1)[0]).decode("ascii")
        header = Header(msg_id, timestamp, sender, recipient)
        _pack_header(header)  # valida los nombres con la misma regla que al sellar
    except (UnicodeDecodeError, InvalidInputError) as exc:
        raise MalformedEnvelopeError("nombres de usuario inválidos en la cabecera") from exc
    header_bytes = body[: rd.pos]
    (blob_len,) = struct.unpack(">I", rd.take(4))
    if blob_len < MIN_BLOB or blob_len > config.MAX_PLAINTEXT_BYTES + MIN_BLOB:
        raise MalformedEnvelopeError("longitud del cifrado fuera de rango")
    blob = rd.take(blob_len)
    signature = rd.take(config.RSA_BLOCK_BYTES)
    if rd.pos != len(body):
        raise MalformedEnvelopeError("bytes sobrantes tras el sobre")
    return _Parsed(header, header_bytes, blob, signature)


def _check_wrapped(wrapped_key: bytes) -> None:
    if len(wrapped_key) != config.RSA_BLOCK_BYTES:
        raise MalformedEnvelopeError(f"clave envuelta de {len(wrapped_key)} B (se esperan {config.RSA_BLOCK_BYTES})")


def _aad(header_bytes: bytes, wrapped_key: bytes) -> bytes:
    return header_bytes + wrapped_key


def _signed(header_bytes: bytes, wrapped_key: bytes, blob: bytes) -> bytes:
    return SIG_CONTEXT + header_bytes + wrapped_key + struct.pack(">I", len(blob)) + blob


def seal(
    plaintext: bytes,
    sender: str,
    recipient: str,
    sender_sign_private: rsa.RSAPrivateKey,
    recipient_enc_public: rsa.RSAPublicKey,
    *,
    now: Optional[float] = None,
) -> SealedEnvelope:
    if len(plaintext) > config.MAX_PLAINTEXT_BYTES:
        raise InvalidInputError(f"documento demasiado grande (máx. {config.MAX_PLAINTEXT_BYTES} B)")
    asymmetric.check_public_key(sender_sign_private.public_key())
    header = Header(os.urandom(MSG_ID_BYTES), int(time.time() if now is None else now), sender, recipient)
    header_bytes = _pack_header(header)

    dek = symmetric.generate_key()
    wrapped_key = asymmetric.oaep_encrypt(recipient_enc_public, dek)
    blob = symmetric.encrypt(dek, plaintext, _aad(header_bytes, wrapped_key))
    signature = asymmetric.pss_sign(sender_sign_private, _signed(header_bytes, wrapped_key, blob))
    body = header_bytes + struct.pack(">I", len(blob)) + blob + signature
    log.info(
        "sobre sellado %s -> %s: AES-256-GCM + RSA-OAEP-%d + RSA-PSS-%d, msg_id=%s",
        sender, recipient, recipient_enc_public.key_size, sender_sign_private.key_size, header.msg_id.hex()[:8],
    )
    return SealedEnvelope(wrapped_key=wrapped_key, body=body, dek=dek)


def peek_header(body: bytes) -> Header:
    """Lee la cabecera SIN verificar nada: sólo para saber qué certificado de emisor validar."""
    return _parse(body).header


def unwrap_dek(recipient_enc_private: rsa.RSAPrivateKey, wrapped_key: bytes) -> bytes:
    _check_wrapped(wrapped_key)
    dek = asymmetric.oaep_decrypt(recipient_enc_private, wrapped_key)
    if len(dek) != config.AES_KEY_BYTES:
        raise DecryptionError("la clave envuelta no tiene el tamaño esperado")
    return dek


def open_envelope(
    wrapped_key: bytes,
    body: bytes,
    dek: bytes,
    sender_sign_public: rsa.RSAPublicKey,
    recipient: str,
    *,
    now: Optional[float] = None,
) -> Tuple[Header, bytes]:
    """Verifica firma, destinatario y vigencia; sólo entonces descifra y comprueba el tag.

    Cualquier fallo lanza una excepción y no se devuelve contenido parcial.
    """
    now = time.time() if now is None else now
    _check_wrapped(wrapped_key)
    p = _parse(body)
    asymmetric.pss_verify(sender_sign_public, p.signature, _signed(p.header_bytes, wrapped_key, p.blob))
    if p.header.recipient != recipient:
        raise InvalidInputError("el sobre va dirigido a otro destinatario")
    if p.header.timestamp > now + config.CLOCK_SKEW_SECONDS or now - p.header.timestamp > config.ENVELOPE_MAX_AGE_SECONDS:
        raise MessageExpiredError("mensaje fuera de la ventana de validez")
    plaintext = symmetric.decrypt(dek, p.blob, _aad(p.header_bytes, wrapped_key))
    log.info("sobre %s: firma RSA-PSS OK y tag AES-GCM OK", p.header.msg_id.hex()[:8])
    return p.header, plaintext
