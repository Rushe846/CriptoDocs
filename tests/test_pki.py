"""PKI: CA, certificados de usuario, validación y revocación (práctica 4 llevada a una app real)."""
import datetime as dt
import os
import stat

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from cripto_docs import config
from cripto_docs.crypto import asymmetric
from cripto_docs.exceptions import (
    CertificateError, CertificateRevokedError, KeystoreError, InvalidInputError,
)
from cripto_docs.pki import revocation, validation
from cripto_docs.pki.ca import CertificateAuthority, Purpose, create_csr, load_ca_certificate, load_crl

PASS = "passphrase de la CA, larga"


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    return CertificateAuthority.create(tmp_path_factory.mktemp("ca"), PASS)


@pytest.fixture(scope="module")
def keys():
    """Un par RSA por usuario/uso, reutilizados entre tests (generar es barato pero no gratis)."""
    return {n: asymmetric.generate_rsa_keypair() for n in ("alice_sign", "alice_enc", "mallory_sign", "bob_sign")}


def validate(ca, cert, user, purpose=Purpose.SIGN, *, crl=None, now=None, anchor=None):
    return validation.validate_user_certificate(
        cert, ca_certificate=anchor or ca.certificate, crl=crl or load_crl(ca.directory),
        expected_username=user, purpose=purpose, now=now,
    )


def issue(ca, user, key, purpose=Purpose.SIGN, **kw):
    return ca.issue_user_certificate(user, purpose, create_csr(user, key), **kw)


def revoke_all(ca):
    """Deja la CA limpia de certificados vigentes para que otros tests puedan reemitir."""
    d = ca.directory / "issued"
    if d.exists():
        for p in d.glob("*.pem"):
            cert = x509.load_pem_x509_certificate(p.read_bytes())
            if not revocation.is_revoked(load_crl(ca.directory), cert.serial_number):
                ca.revoke(cert)


@pytest.fixture(autouse=True)
def clean(ca):
    yield
    revoke_all(ca)


# --- caso feliz ---
def test_valid_sign_and_enc_certificates(ca, keys):
    s = issue(ca, "alice", keys["alice_sign"], Purpose.SIGN)
    e = issue(ca, "alice", keys["alice_enc"], Purpose.ENCRYPT)
    assert asymmetric.public_key_to_der(validate(ca, s, "alice", Purpose.SIGN)) == asymmetric.public_key_to_der(
        keys["alice_sign"].public_key()
    )
    assert validate(ca, e, "alice", Purpose.ENCRYPT).key_size == 3072


def test_certificate_contents(ca, keys):
    c = issue(ca, "alice", keys["alice_sign"])
    san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == [f"alice.{config.USER_DOMAIN}"]
    assert c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    ku = c.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.digital_signature and not ku.key_encipherment
    assert c.issuer == ca.certificate.subject


# --- los tres casos de la práctica 4 (4b), con usuarios en vez de hostnames ---
def test_certificate_of_another_user_is_rejected_even_with_valid_signature(ca, keys):
    """P4 §3d: la firma de la CA es válida, pero la identidad no es la esperada."""
    mallory = issue(ca, "mallory", keys["mallory_sign"])
    ca.certificate.public_key()  # firma válida: la CA lo emitió
    mallory.verify_directly_issued_by(ca.certificate)
    with pytest.raises(CertificateError):
        validate(ca, mallory, "alice")
    validate(ca, mallory, "mallory")  # y para su dueño sí es válido


def test_expired_certificate_is_rejected(ca, keys):
    old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=100)
    c = issue(ca, "alice", keys["alice_sign"], now=old, validity_days=30)
    with pytest.raises(CertificateError):
        validate(ca, c, "alice")


def test_not_yet_valid_certificate_is_rejected(ca, keys):
    future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)
    c = issue(ca, "alice", keys["alice_sign"], now=future)
    with pytest.raises(CertificateError):
        validate(ca, c, "alice")


# --- errores de la práctica 4 que verify_cert no veía ---
def test_certificate_from_another_ca_is_rejected(ca, keys, tmp_path):
    rogue = CertificateAuthority.create(tmp_path / "rogue", PASS)
    c = issue(rogue, "alice", keys["alice_sign"])
    with pytest.raises(CertificateError):
        validate(ca, c, "alice")


def test_certificate_used_for_the_wrong_purpose_is_rejected(ca, keys):
    s = issue(ca, "alice", keys["alice_sign"], Purpose.SIGN)
    e = issue(ca, "alice", keys["alice_enc"], Purpose.ENCRYPT)
    with pytest.raises(CertificateError):
        validate(ca, s, "alice", Purpose.ENCRYPT)
    with pytest.raises(CertificateError):
        validate(ca, e, "alice", Purpose.SIGN)


def _manual_cert(ca, user, key, *, is_ca=False, ku="sign", with_ku=True):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, user)])
    now = dt.datetime.now(dt.timezone.utc)
    b = (
        x509.CertificateBuilder().subject_name(name).issuer_name(ca.certificate.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(f"{user}.{config.USER_DOMAIN}")]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.certificate.public_key()), critical=False)
    )
    if with_ku:
        b = b.add_extension(
            x509.KeyUsage(ku == "sign", False, ku == "enc", False, False, ku == "ca", ku == "ca", False, False), critical=True
        )
    return b.sign(ca._key, hashes.SHA256())


def test_user_certificate_flagged_as_ca_is_rejected(ca, keys):
    with pytest.raises(CertificateError):
        validate(ca, _manual_cert(ca, "alice", keys["alice_sign"], is_ca=True), "alice")


def test_certificate_with_ca_key_usage_is_rejected(ca, keys):
    with pytest.raises(CertificateError):
        validate(ca, _manual_cert(ca, "alice", keys["alice_sign"], ku="ca"), "alice")


def test_certificate_without_key_usage_is_rejected(ca, keys):
    with pytest.raises(CertificateError):
        validate(ca, _manual_cert(ca, "alice", keys["alice_sign"], with_ku=False), "alice")


def test_weak_rsa_key_is_not_certified(ca):
    weak = rsa.generate_private_key(65537, 2048)
    with pytest.raises(InvalidInputError):
        issue(ca, "alice", weak)


def test_non_ca_certificate_cannot_be_used_as_trust_anchor(ca, keys):
    c = issue(ca, "alice", keys["alice_sign"])
    with pytest.raises(CertificateError):
        validate(ca, c, "alice", anchor=c)


# --- emisión: CSR y reglas de la CA ---
def test_csr_with_other_common_name_is_refused(ca, keys):
    with pytest.raises(CertificateError):
        ca.issue_user_certificate("alice", Purpose.SIGN, create_csr("mallory", keys["mallory_sign"]))


def test_csr_with_invalid_signature_is_refused(ca, keys):
    der = bytearray(create_csr("alice", keys["alice_sign"]).public_bytes(serialization.Encoding.DER))
    der[-5] ^= 1  # corrompe la firma de la CSR (prueba de posesión)
    bad = x509.load_der_x509_csr(bytes(der))
    with pytest.raises(CertificateError):
        ca.issue_user_certificate("alice", Purpose.SIGN, bad)


def test_invalid_usernames_are_refused(ca, keys):
    for bad in ("a", "../x", "x" * 40, "a b"):
        with pytest.raises(InvalidInputError):
            ca.issue_user_certificate(bad, Purpose.SIGN, create_csr("alice", keys["alice_sign"]))


def test_no_second_current_certificate_for_same_user_and_purpose(ca, keys):
    issue(ca, "alice", keys["alice_sign"])
    with pytest.raises(CertificateError):
        issue(ca, "alice", keys["alice_sign"])


def test_reissue_allowed_after_revocation(ca, keys):
    first = issue(ca, "alice", keys["alice_sign"])
    ca.revoke(first)
    second = issue(ca, "alice", keys["alice_sign"])
    assert second.serial_number != first.serial_number
    validate(ca, second, "alice")


# --- revocación ---
def test_revoked_certificate_is_rejected(ca, keys):
    c = issue(ca, "alice", keys["alice_sign"])
    validate(ca, c, "alice")
    ca.revoke(c)
    with pytest.raises(CertificateRevokedError):
        validate(ca, c, "alice")


def test_revocation_persists_after_reloading_the_ca(ca, keys):
    c = issue(ca, "alice", keys["alice_sign"])
    ca.revoke(c)
    reloaded = CertificateAuthority.load(ca.directory, PASS)
    assert revocation.is_revoked(load_crl(reloaded.directory), c.serial_number)
    assert revocation.crl_number(load_crl(ca.directory)) >= 2


def test_cannot_revoke_a_certificate_from_another_ca(ca, keys, tmp_path):
    foreign = issue(CertificateAuthority.create(tmp_path / "f", PASS), "alice", keys["alice_sign"])
    with pytest.raises(CertificateError):
        ca.revoke(foreign)


def test_crl_signed_by_someone_else_is_rejected(ca, keys, tmp_path):
    """Un atacante con su propia 'CA' del mismo nombre no puede colar una CRL vacía."""
    c = issue(ca, "alice", keys["alice_sign"])
    ca.revoke(c)
    fake = CertificateAuthority.create(tmp_path / "fake", PASS)
    with pytest.raises(CertificateError):
        validate(ca, c, "alice", crl=load_crl(fake.directory))


def test_expired_crl_fails_closed_and_refresh_fixes_it(ca, keys):
    c = issue(ca, "alice", keys["alice_sign"])
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=config.CRL_VALIDITY_DAYS + 1)
    with pytest.raises(CertificateError):
        validate(ca, c, "alice", now=later)
    ca.refresh_crl(now=later)
    validate(ca, c, "alice", now=later)


# --- la CA y su clave ---
def test_ca_key_is_never_in_clear_and_has_0600(ca):
    raw = (ca.directory / "ca_key.json").read_bytes()
    assert b"PRIVATE KEY" not in raw and asymmetric.private_key_to_der(ca._key)[40:80] not in raw
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(ca.directory / "ca_key.json").st_mode) == 0o600


def test_ca_loads_with_right_passphrase_only(ca):
    assert CertificateAuthority.load(ca.directory, PASS).certificate == ca.certificate
    with pytest.raises(KeystoreError):
        CertificateAuthority.load(ca.directory, "otra passphrase larga 1")


def test_ca_is_not_created_twice(ca):
    with pytest.raises(KeystoreError):
        CertificateAuthority.create(ca.directory, PASS)


def test_ca_certificate_is_a_proper_root(ca):
    cert = load_ca_certificate(ca.directory)
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca and bc.path_length == 0
    assert cert.subject == cert.issuer and cert.public_key().key_size == 3072


def test_missing_certificate_is_a_clean_error(ca):
    with pytest.raises(CertificateError):
        validation.load_and_validate(ca.directory, "nobody", Purpose.SIGN)


def test_load_and_validate_shortcut(ca, keys):
    issue(ca, "alice", keys["alice_sign"])
    assert validation.load_and_validate(ca.directory, "alice", Purpose.SIGN).key_size == 3072


def test_user_with_different_case_does_not_impersonate(ca, keys):
    """El SAN (DNS) no distingue mayúsculas, pero 'Alice' y 'alice' son usuarios distintos: lo impide el CN."""
    c = issue(ca, "Alice", keys["alice_sign"])
    with pytest.raises(CertificateError):
        validate(ca, c, "alice")
    validate(ca, c, "Alice")
