"""Validación completa de certificados de usuario (lo que faltaba en `verify_cert` de la práctica 4).

verify_cert de la práctica 4 sólo comprobaba la firma de la CA: un certificado de attacker.com
firmado por la misma CA pasaba. Aquí se comprueba TODO y cualquier fallo lanza CertificateError:

  1. CRL firmada por la CA y vigente (fail-closed si caducó)
  2. Cadena hasta la CA de confianza, firma, vigencia, BasicConstraints (ca=False) e identidad:
     el SAN debe ser EXACTAMENTE <usuario esperado>.users.criptodocs.local
     -> delegado en `cryptography.x509.verification.PolicyBuilder` (no se valida a mano: P4 §5e)
  3. KeyUsage coherente con el uso pedido (firma != cifrado)
  4. CN igual al usuario esperado
  5. Clave RSA con tamaño suficiente
  6. Serie no revocada
Devuelve la clave pública ya autenticada; es la única que debe usarse después.
"""
import datetime as dt
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from cryptography.x509.verification import DNSName, PolicyBuilder, Store, VerificationError

from cripto_docs.crypto import asymmetric
from cripto_docs.exceptions import CertificateError, CertificateRevokedError, InvalidInputError
from cripto_docs.pki import ca as ca_module
from cripto_docs.pki import revocation
from cripto_docs.pki.ca import Purpose, user_dns_name
from cripto_docs.logging_setup import get_logger
from cripto_docs.users.policy import validate_username

log = get_logger(__name__)


def _check_trust_anchor(ca_certificate: x509.Certificate) -> None:
    try:
        bc = ca_certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        ku = ca_certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise CertificateError("la CA de confianza no declara BasicConstraints/KeyUsage") from exc
    if not bc.ca or not ku.key_cert_sign:
        raise CertificateError("el certificado de confianza no es una CA")


def validate_user_certificate(
    certificate: x509.Certificate,
    *,
    ca_certificate: x509.Certificate,
    crl: x509.CertificateRevocationList,
    expected_username: str,
    purpose: Purpose,
    now: Optional[dt.datetime] = None,
) -> rsa.RSAPublicKey:
    now = now or dt.datetime.now(dt.timezone.utc)
    validate_username(expected_username)

    _check_trust_anchor(ca_certificate)
    revocation.verify_crl(crl, ca_certificate, now)

    try:
        PolicyBuilder().store(Store([ca_certificate])).time(now).build_server_verifier(
            DNSName(user_dns_name(expected_username))
        ).verify(certificate, [])
    except VerificationError as exc:
        log.warning("certificado de '%s' rechazado: %s", expected_username, exc)
        raise CertificateError(f"certificado no válido para '{expected_username}': {exc}") from exc

    try:
        ku = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise CertificateError("el certificado no declara KeyUsage") from exc
    if ku.key_cert_sign or ku.crl_sign:
        raise CertificateError("un certificado de usuario no puede ser de CA")
    wants_sign = purpose is Purpose.SIGN
    if ku.digital_signature != wants_sign or ku.key_encipherment == wants_sign:
        raise CertificateError(f"el certificado no está emitido para el uso '{purpose.value}'")

    cn = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cn) != 1 or cn[0].value != expected_username:
        raise CertificateError("el CN del certificado no coincide con el usuario esperado")

    try:
        public_key = asymmetric.check_public_key(certificate.public_key())
    except InvalidInputError as exc:
        raise CertificateError(str(exc)) from exc

    if revocation.is_revoked(crl, certificate.serial_number):
        raise CertificateRevokedError(f"certificado {certificate.serial_number:x} revocado")
    log.info(
        "certificado %s de '%s' validado: cadena, vigencia, SAN, KeyUsage, RSA-%d y CRL correctos",
        purpose.value, expected_username, public_key.key_size,
    )
    return public_key


def load_and_validate(
    directory: Path, username: str, purpose: Purpose, *, now: Optional[dt.datetime] = None
) -> rsa.RSAPublicKey:
    """Atajo: lee del directorio de la CA el certificado, la CA y la CRL, y los valida."""
    return validate_user_certificate(
        ca_module.load_user_certificate(directory, username, purpose),
        ca_certificate=ca_module.load_ca_certificate(directory),
        crl=ca_module.load_crl(directory),
        expected_username=username,
        purpose=purpose,
        now=now,
    )
