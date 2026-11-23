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

# --- Rutas ---
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DICTIONARY_PATH = PROJECT_ROOT / "diccionario.txt"
DB_PATH = PROJECT_ROOT / "data" / "users.db"