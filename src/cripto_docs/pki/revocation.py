"""Revocación mediante CRL X.509 firmada por la CA (el verificador de `cryptography` no la comprueba).

La CRL se valida antes de usarla: firma de la CA, emisor correcto y vigencia (last/next update).
Una CRL caducada se rechaza (fail-closed): sin lista fresca no se acepta ningún certificado.
"""
import datetime as dt
from typing import Dict

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cripto_docs import config
from cripto_docs.exceptions import CertificateError


def build_crl(
    ca_certificate: x509.Certificate,
    ca_private_key: rsa.RSAPrivateKey,
    revoked: Dict[int, dt.datetime],
    crl_number: int,
    now: dt.datetime,
) -> x509.CertificateRevocationList:
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_certificate.subject)
        .last_update(now)
        .next_update(now + dt.timedelta(days=config.CRL_VALIDITY_DAYS))
        .add_extension(x509.CRLNumber(crl_number), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_certificate.public_key()), critical=False)
    )
    for serial, when in sorted(revoked.items()):
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(when).build()
        )
    return builder.sign(ca_private_key, hashes.SHA256())


def crl_to_pem(crl: x509.CertificateRevocationList) -> bytes:
    return crl.public_bytes(serialization.Encoding.PEM)


def crl_from_pem(pem: bytes) -> x509.CertificateRevocationList:
    try:
        return x509.load_pem_x509_crl(pem)
    except ValueError as exc:
        raise CertificateError("CRL ilegible") from exc


def revoked_entries(crl: x509.CertificateRevocationList) -> Dict[int, dt.datetime]:
    return {r.serial_number: r.revocation_date_utc for r in crl}


def crl_number(crl: x509.CertificateRevocationList) -> int:
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        return 0


def verify_crl(crl: x509.CertificateRevocationList, ca_certificate: x509.Certificate, now: dt.datetime) -> None:
    if crl.issuer != ca_certificate.subject or not crl.is_signature_valid(ca_certificate.public_key()):
        raise CertificateError("CRL no firmada por la CA de confianza")
    skew = dt.timedelta(seconds=config.CLOCK_SKEW_SECONDS)
    if crl.last_update_utc - skew > now:
        raise CertificateError("CRL emitida en el futuro")
    if crl.next_update_utc is None or crl.next_update_utc < now:
        raise CertificateError("CRL caducada: no se puede comprobar la revocación")


def is_revoked(crl: x509.CertificateRevocationList, serial_number: int) -> bool:
    return crl.get_revoked_certificate_by_serial_number(serial_number) is not None
