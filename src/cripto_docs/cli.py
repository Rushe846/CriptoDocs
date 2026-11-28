"""Línea de comandos.  Uso:  python -m cripto_docs [-v] <comando> ..."""
import argparse
import datetime as dt
import getpass
import sys
from pathlib import Path

from cripto_docs import config
from cripto_docs.client import client
from cripto_docs.exceptions import CryptoDocsError, InvalidInputError
from cripto_docs.logging_setup import setup_logging
from cripto_docs.users.policy import validate_password, validate_username


MAX_TRIES = 3


def _secret(prompt: str) -> str:
    return getpass.getpass(prompt)


def _new_secret(prompt: str) -> str:
    """Pide una contraseña NUEVA: valida la política al momento, la pide dos veces y deja reintentar."""
    for _ in range(MAX_TRIES):
        value = getpass.getpass(prompt)
        try:
            validate_password(value)
        except InvalidInputError as exc:  # incluye WeakPasswordError
            print(f"  {exc}", file=sys.stderr)
            continue
        if getpass.getpass("Repítela: ") == value:
            return value
        print("  Las dos entradas no coinciden.", file=sys.stderr)
    raise InvalidInputError("demasiados intentos fallidos")


def _read_limited(path: str, limit: int, what: str) -> bytes:
    p = Path(path)
    if p.stat().st_size > limit:
        raise InvalidInputError(f"{what} demasiado grande (máx. {limit} B)")
    return p.read_bytes()


# El sobre no lleva nombre de fichero (un nombre elegido por el emisor permitiría escribir fuera de la
# carpeta de salida). Al recibir, la extensión se deduce del contenido con esta lista fija.
_SIGNATURES = (
    (b"%PDF-", ".pdf"),
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"\xff\xd8\xff", ".jpg"),
    (b"GIF87a", ".gif"),
    (b"GIF89a", ".gif"),
    (b"PK\x03\x04", ".zip"),
)
_TEXT_CONTROL = set(range(0, 32)) - {9, 10, 13}  # tabulador, salto de línea y retorno de carro valen


def guess_extension(data: bytes) -> str:
    """Extensión según los primeros bytes (o .txt si es texto UTF-8, o .bin). Nunca depende del emisor."""
    for magic, ext in _SIGNATURES:
        if data.startswith(magic):
            return ext
    if data and not _TEXT_CONTROL.intersection(data):
        try:
            data.decode("utf-8")
            return ".txt"
        except UnicodeDecodeError:
            pass
    return ".bin"


def cmd_init_ca(args, ws):
    client.init_ca(ws, _new_secret("Passphrase de la CA: "))
    print(f"CA creada en {ws.ca_dir}")

def cmd_refresh_crl(args, ws):
    client.refresh_crl(ws, _secret("Passphrase de la CA: "))
    print(f"CRL reemitida: válida {config.CRL_VALIDITY_DAYS} días más.")


def cmd_register(args, ws):
    validate_username(args.user)  # falla antes de pedir nada si el nombre no vale
    password = _new_secret(f"Contraseña para {args.user}: ")
    ca_pass = _secret("Passphrase de la CA: ")
    client.register_user(ws, args.user, password, ca_pass)
    print(f"Usuario '{args.user}' registrado (claves y certificados creados).")


def cmd_send(args, ws):
    document = _read_limited(args.file, config.MAX_PLAINTEXT_BYTES, "documento")
    cover = _read_limited(args.cover, 32 * 1024 * 1024, "imagen")
    password = _secret(f"Contraseña de {args.sender}: ")
    name = client.send(ws, args.sender, password, args.recipient, document, cover)
    print(f"Enviado. Imagen depositada en el buzón: {name}")


def cmd_receive(args, ws):
    password = _secret(f"Contraseña de {args.user}: ")
    result = client.receive(ws, args.user, password, delete=not args.keep)
    out = Path(args.out)
    for m in result.messages:
        out.mkdir(parents=True, exist_ok=True)
        target = out / f"{m.header.sender}_{m.header.msg_id.hex()[:8]}{guess_extension(m.plaintext)}"
        target.write_bytes(m.plaintext)
        when = dt.datetime.fromtimestamp(m.header.timestamp, dt.timezone.utc).isoformat(timespec="seconds")
        print(f"OK  de {m.header.sender} ({when}): {len(m.plaintext)} B -> {target}")
    for r in result.rejected:
        print(f"RECHAZADO {r.mailbox_name}: {r.reason}", file=sys.stderr)
    if not result.messages and not result.rejected:
        print("No hay mensajes para ti.")
    return 2 if result.rejected else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cripto_docs", description="Documentos confidenciales ocultos en PNG.")
    p.add_argument("-v", "--verbose", action="store_true", help="muestra algoritmos y tamaños de clave")
    p.add_argument("--root", default=str(config.DATA_DIR), help="directorio de datos")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("init-ca", help="crea la autoridad de certificación")
    s.set_defaults(func=cmd_init_ca)

    s = sub.add_parser("refresh-crl", help="reemite la CRL (caduca cada 7 días)")
    s.set_defaults(func=cmd_refresh_crl)

    s = sub.add_parser("register", help="registra un usuario")
    s.add_argument("user")
    s.set_defaults(func=cmd_register)

    s = sub.add_parser("send", help="envía un documento")
    s.add_argument("--from", dest="sender", required=True)
    s.add_argument("--to", dest="recipient", required=True)
    s.add_argument("--file", required=True, help="documento a enviar")
    s.add_argument("--cover", required=True, help="imagen PNG portadora")
    s.set_defaults(func=cmd_send)

    s = sub.add_parser("receive", help="recoge los mensajes del buzón")
    s.add_argument("--user", required=True)
    s.add_argument("--out", default="recibidos", help="carpeta de salida")
    s.add_argument("--keep", action="store_true", help="no borrar del buzón lo recibido")
    s.set_defaults(func=cmd_receive)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.verbose)
    ws = client.Workspace(Path(args.root))
    try:
        return args.func(args, ws) or 0
    except (CryptoDocsError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
