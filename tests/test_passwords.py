"""Política de contraseñas y credenciales (Fase 1)."""
import pytest

from cripto_docs import config
from cripto_docs.crypto import passwords
from cripto_docs.crypto.kdf import INFO_KEYSTORE, INFO_LOGIN, derive_master_key, derive_subkey
from cripto_docs.exceptions import InvalidInputError, WeakPasswordError
from cripto_docs.users import policy

GOOD = "una-frase-larga-y-unica-77"


@pytest.fixture
def dictionary(tmp_path, monkeypatch):
    """Diccionario pequeño y controlado (la caché de la política se limpia antes y después)."""
    path = tmp_path / "diccionario.txt"
    path.write_text("contraseña1234\n  PasswordPassword  \n\nabalaustrada\n", encoding="utf-8")
    monkeypatch.setattr(config, "DICTIONARY_PATH", path)
    policy._forbidden.cache_clear()
    yield path
    policy._forbidden.cache_clear()


def test_contrasena_valida(dictionary):
    policy.validate_password(GOOD)


def test_demasiado_corta(dictionary):
    with pytest.raises(WeakPasswordError):
        policy.validate_password("a" * (config.MIN_PASSWORD_LENGTH - 1))
    policy.validate_password("a1b2c3d4e5f6")  # justo el mínimo


def test_demasiado_larga(dictionary):
    with pytest.raises(InvalidInputError):
        policy.validate_password("a" * (config.MAX_PASSWORD_LENGTH + 1))
    policy.validate_password("ab" * (config.MAX_PASSWORD_LENGTH // 2))  # justo el máximo


def test_vacia_o_no_texto(dictionary):
    with pytest.raises(WeakPasswordError):
        policy.validate_password("")
    for bad in (None, 123456789012, b"contrasena-en-bytes"):
        with pytest.raises(InvalidInputError):
            policy.validate_password(bad)


@pytest.mark.parametrize("word", ["contraseña1234", "CONTRASEÑA1234", "passwordpassword"])
def test_rechaza_palabras_del_diccionario_sin_importar_mayusculas(dictionary, word):
    with pytest.raises(WeakPasswordError):
        policy.validate_password(word)


def test_sin_fichero_de_diccionario_no_rompe(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DICTIONARY_PATH", tmp_path / "no-existe.txt")
    policy._forbidden.cache_clear()
    try:
        policy.validate_password(GOOD)
    finally:
        policy._forbidden.cache_clear()


def test_diccionario_real_de_la_p1_esta_cargado():
    """diccionario.txt del repo no puede estar vacío: si lo está, la política no rechaza nada."""
    policy._forbidden.cache_clear()
    assert len(policy._forbidden()) > 50_000
    with pytest.raises(WeakPasswordError):
        policy.validate_password("abalaustrada")  # 12 letras, palabra del diccionario real


@pytest.mark.parametrize("name", ["alice", "Bob_01", "a.b-c", "x" * 32, "abc"])
def test_usuarios_validos(name):
    policy.validate_username(name)


@pytest.mark.parametrize("name", ["", "ab", "x" * 33, "../etc/passwd", "a b c", "alice\n", "ali\x00ce",
                                  "álvaro", "alice;DROP", "' OR '1'='1", None, 42])
def test_usuarios_no_validos(name):
    with pytest.raises(InvalidInputError):
        policy.validate_username(name)


def test_credenciales_sal_aleatoria_por_usuario():
    salt1, ver1 = passwords.create_credentials(GOOD)
    salt2, ver2 = passwords.create_credentials(GOOD)
    assert len(salt1) == len(salt2) == config.SALT_SIZE
    assert salt1 != salt2
    assert ver1 != ver2  # misma contraseña, distinto verificador: no se pueden agrupar usuarios
    assert len(ver1) == 32


def test_check_password_correcta_e_incorrecta():
    salt, verifier = passwords.create_credentials(GOOD)
    key = passwords.check_password(GOOD, salt, verifier)
    assert isinstance(key, bytes) and len(key) == config.DERIVED_KEY_SIZE
    assert passwords.check_password(GOOD + "x", salt, verifier) is None
    assert passwords.check_password(GOOD, bytes(config.SALT_SIZE), verifier) is None  # otra sal


def test_el_verificador_guardado_no_sirve_como_clave_del_keystore():
    """Quien robe la BD no obtiene la clave que cifra las claves privadas."""
    salt, verifier = passwords.create_credentials(GOOD)
    keystore_key = passwords.check_password(GOOD, salt, verifier)
    assert verifier != keystore_key
    master = derive_master_key(GOOD, salt)
    assert derive_subkey(master, INFO_LOGIN) == verifier
    assert derive_subkey(master, INFO_KEYSTORE) == keystore_key
