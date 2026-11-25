"""Configuración central del proyecto. SOLO PARAMETROS"""
from pathlib import Path

# --- scrypt (contraseñas y derivación de claves) ---
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
SALT_SIZE = 16          # bytes
DERIVED_KEY_SIZE = 32   # bytes

# --- Política de contraseñas y usuarios ---
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
USERNAME_PATTERN = r"^[A-Za-z0-9_.-]{3,32}$"

# --- Retardo creciente tras fallos de login ---
FAILS_BEFORE_DELAY = 3
BASE_DELAY_SECONDS = 2
MAX_DELAY_SECONDS = 60

# --- Cifrado simétrico (AES-256-GCM) ---
AES_KEY_BYTES = 32
GCM_NONCE_BYTES = 12    # 96 bit
GCM_TAG_BYTES = 16

# --- RSA ---
RSA_KEY_BITS = 3072     # ~128 bit de seguridad (NIST SP 800-57)
MIN_RSA_BITS = 3072     # no se acepta ninguna clave pública menor
RSA_PUBLIC_EXPONENT = 65537
RSA_BLOCK_BYTES = RSA_KEY_BITS // 8   # firma PSS o clave envuelta con OAEP: 384 bytes

# --- Sobres ---
MAX_PLAINTEXT_BYTES = 1 << 20          # 1 MiB
ENVELOPE_MAX_AGE_SECONDS = 30 * 24 * 3600

# --- PKI ---
USER_DOMAIN = "users.criptodocs.local"  # SAN de cada usuario: <usuario>.<USER_DOMAIN>
CA_COMMON_NAME = "CriptoDocs Root CA"
CA_VALIDITY_DAYS = 3650
USER_CERT_VALIDITY_DAYS = 365
CRL_VALIDITY_DAYS = 7
CLOCK_SKEW_SECONDS = 300

# --- Rutas ---
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DICTIONARY_PATH = PROJECT_ROOT / "diccionario.txt"
DB_PATH = PROJECT_ROOT / "data" / "users.db"


# --- Esteganografía ---
STEGO_MAX_OCCUPANCY = 0.25        # como mucho el 25 % de los bits de la imagen
STEGO_MAX_PIXELS = 4_000_000      # ~2000x2000: limita memoria y bombas de descompresión



# --- Datos de ejecución ---
DATA_DIR = PROJECT_ROOT / "data"
