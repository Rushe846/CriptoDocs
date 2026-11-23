"""Autoridad de certificación propia (práctica 4, ampliada).

Directorio de la CA:
    ca_key.json   clave privada de la CA, cifrada (scrypt + AES-256-GCM), permisos 0600
    ca_cert.pem   certificado raíz autofirmado (público; es el ancla de confianza)
    crl.pem       lista de revocación firmada
    issued/       certificados emitidos: <usuario>_sign.pem y <usuario>_enc.pem

Cada usuario obtiene DOS certificados (uno por par RSA) con KeyUsage distinto. La CA exige una
CSR firmada con la clave privada del solicitante (prueba de posesión) y fija ella misma el SAN
(<usuario>.users.criptodocs.local), nunca lo copia de lo que pida el cliente.
"""
import datetime as dt
from enum import Enum
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from cripto_docs import config
from cripto_docs.crypto import asymmetric, keystore
from cripto_docs.exceptions import CertificateError, KeystoreError
from cripto_docs.pki import revocation
from cripto_docs.logging_setup import get_logger
from cripto_docs.users.policy import validate_username

log = get_logger(__name__)

_KEY_FILE, _CERT_FILE, _CRL_FILE, _ISSUED = "ca_key.json", "ca_cert.pem", "crl.pem", "issued"
_KEY_AAD = b"cripto_docs/ca-key/v1"
_KEY_LABEL = "ca"


class Purpose(Enum):
    SIGN = "sign"
    ENCRYPT = "enc"


def user_dns_name(username: str) -> str:
    return f"{username}.{config.USER_DOMAIN}"


def _key_usage(purpose: Purpose) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=purpose is Purpose.SIGN,
        content_commitment=False,
        key_encipherment=purpose is Purpose.ENCRYPT,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# --- lado cliente: CSR y lectura de ficheros públicos ---
def create_csr(username: str, private_key: rsa.RSAPrivateKey) -> x509.CertificateSigningRequest:
    """CSR firmada con la clave privada: demuestra que quien pide el certificado posee la clave."""
    validate_username(username)
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, username)]))
        .sign(private_key, hashes.SHA256())
    )


def _read_pem_cert(path: Path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(Path(path).read_bytes())
    except (FileNotFoundError, ValueError) as exc:
        raise CertificateError(f"certificado no disponible: {Path(path).name}") from exc


def load_ca_certificate(directory: Path) -> x509.Certificate:
    return _read_pem_cert(Path(directory) / _CERT_FILE)


def load_user_certificate(directory: Path, username: str, purpose: Purpose) -> x509.Certificate:
    validate_username(username)
    return _read_pem_cert(Path(directory) / _ISSUED / f"{username}_{purpose.value}.pem")


def load_crl(directory: Path) -> x509.CertificateRevocationList:
    try:
        return revocation.crl_from_pem((Path(directory) / _CRL_FILE).read_bytes())
    except FileNotFoundError as exc:
        raise CertificateError("CRL no disponible") from exc


class CertificateAuthority:
    def __init__(self, directory: Path, certificate: x509.Certificate, private_key: rsa.RSAPrivateKey):
        self.directory = Path(directory)
        self.certificate = certificate
        self._key = private_key

    # --- ciclo de vida ---
    @classmethod
    def create(cls, directory: Path, passphrase: str, *, now: Optional[dt.datetime] = None) -> "CertificateAuthority":
        directory = Path(directory)
        if (directory / _KEY_FILE).exists():
            raise KeystoreError("ya existe una CA en ese directorio")
        now = now or _utcnow()
        key = asymmetric.generate_rsa_keypair()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, config.CA_COMMON_NAME)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(seconds=config.CLOCK_SKEW_SECONDS))
            .not_valid_after(now + dt.timedelta(days=config.CA_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        keystore.write_private_file(
            directory / _KEY_FILE,
            keystore.protect_secret(asymmetric.private_key_to_der(key), passphrase, label=_KEY_LABEL, aad=_KEY_AAD),
        )
        (directory / _CERT_FILE).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        ca = cls(directory, cert, key)
        ca._write_crl({}, 1, now)
        log.info("CA creada: RSA-%d, SHA-256, clave cifrada con passphrase (scrypt + AES-256-GCM)", key.key_size)
        return ca

    @classmethod
    def load(cls, directory: Path, passphrase: str) -> "CertificateAuthority":
        directory = Path(directory)
        der = keystore.unprotect_secret(
            keystore.read_private_file(directory / _KEY_FILE), passphrase, label=_KEY_LABEL, aad=_KEY_AAD
        )
        key = asymmetric.private_key_from_der(der)
        cert = load_ca_certificate(directory)
        if cert.public_key().public_numbers() != key.public_key().public_numbers():
            raise CertificateError("el certificado de la CA no corresponde a su clave privada")
        return cls(directory, cert, key)

    # --- emisión ---
    def issue_user_certificate(
        self,
        username: str,
        purpose: Purpose,
        csr: x509.CertificateSigningRequest,
        *,
        now: Optional[dt.datetime] = None,
        validity_days: int = config.USER_CERT_VALIDITY_DAYS,
    ) -> x509.Certificate:
        validate_username(username)
        now = now or _utcnow()
        if not csr.is_signature_valid:
            raise CertificateError("CSR con firma inválida: no se demuestra posesión de la clave")
        cn = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if len(cn) != 1 or cn[0].value != username:
            raise CertificateError("el CN de la CSR no coincide con el usuario registrado")
        public_key = asymmetric.check_public_key(csr.public_key())

        path = Path(self.directory) / _ISSUED / f"{username}_{purpose.value}.pem"
        if path.exists() and self._is_current(_read_pem_cert(path), now):
            raise CertificateError(f"'{username}' ya tiene un certificado {purpose.value} vigente; revócalo antes")

        not_after = min(now + dt.timedelta(days=validity_days), self.certificate.not_valid_after_utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(self.certificate.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(seconds=config.CLOCK_SKEW_SECONDS))
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(_key_usage(purpose), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(user_dns_name(username))]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.certificate.public_key()), critical=False)
            .sign(self._key, hashes.SHA256())
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        log.info("emitido certificado %s de '%s' (serie %x, caduca %s)", purpose.value, username, cert.serial_number, not_after.date())
        return cert

    def _is_current(self, cert: x509.Certificate, now: dt.datetime) -> bool:
        crl = load_crl(self.directory)
        return cert.not_valid_after_utc > now and not revocation.is_revoked(crl, cert.serial_number)

    # --- revocación ---
    def revoke(self, certificate: x509.Certificate, *, now: Optional[dt.datetime] = None) -> None:
        now = now or _utcnow()
        if certificate.issuer != self.certificate.subject or not _signed_by(certificate, self.certificate):
            raise CertificateError("ese certificado no lo emitió esta CA")
        old = load_crl(self.directory)
        entries = revocation.revoked_entries(old)
        entries.setdefault(certificate.serial_number, now)
        self._write_crl(entries, revocation.crl_number(old) + 1, now)
        log.info("certificado %x revocado; CRL actualizada", certificate.serial_number)

    def refresh_crl(self, *, now: Optional[dt.datetime] = None) -> None:
        """Reemite la CRL (nuevos last/next update) sin cambiar su contenido."""
        old = load_crl(self.directory)
        self._write_crl(revocation.revoked_entries(old), revocation.crl_number(old) + 1, now or _utcnow())

    def _write_crl(self, entries, number: int, now: dt.datetime) -> None:
        crl = revocation.build_crl(self.certificate, self._key, entries, number, now)
        (Path(self.directory) / _CRL_FILE).write_bytes(revocation.crl_to_pem(crl))


def _signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False
