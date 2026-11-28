# CriptoDocs

Aplicación de línea de comandos para enviar documentos confidenciales entre usuarios. Cada documento se
**cifra** (AES-256-GCM), se **firma** (RSA-PSS) y se **esconde en un PNG** (LSB matching con posiciones
pseudoaleatorias). La imagen se deja en un buzón (una carpeta pública en la que no se confía); el destinatario la
recoge, valida el certificado del emisor, verifica la firma y descifra. La esteganografía es el canal de transporte,
no la protección: aunque se encuentre el mensaje, sigue cifrado y firmado.

Práctica final de Criptografía (UC3M). Memoria en `docs/Memoria_CriptoDocs.pdf`, ataques y sus pruebas en
`docs/tabla_ataques.md`.

## Instalación

Requiere **Python 3.12 o superior** (las versiones fijadas de NumPy y Pillow lo exigen).

```bash
python3.12 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python -m pytest                     # unas 330 pruebas, ~1,5 min (scrypt y RSA-3072 son caros a propósito)
```

No hace falta instalar el paquete: `pyproject.toml` ya añade `src/` al `pythonpath` de pytest, y para la CLI basta
`PYTHONPATH=src` (o `pip install -e .`).

## Uso

```bash
export PYTHONPATH=src
python -m cripto_docs init-ca                      # CA propia (pide una passphrase)
python -m cripto_docs register alice               # cuenta + 2 pares RSA-3072 + 2 certificados
python -m cripto_docs register bob
python -m cripto_docs send --from alice --to bob --file informe.pdf --cover foto.png
python -m cripto_docs receive --user bob --out recibidos
```

* `-v` / `--verbose` (antes del subcomando) muestra algoritmos y tamaños de clave, nunca secretos.
* `--root DIR` cambia la carpeta de datos (por defecto `data/`: BD de usuarios, CA, keystores, buzón).
* La imagen portadora debe ser **PNG** (JPEG se rechaza) y el documento no puede pasar de 1 MiB. El mensaje usa como
  mucho el 25 % de los bits de la imagen; si no cabe, `send` falla.
* `receive` devuelve código 2 si algún sobre del buzón se rechaza (replay, firma mala, certificado revocado...).
* El sobre no lleva nombre de fichero (si lo llevara, el emisor podría escribir fuera de la carpeta de salida):
  `receive` guarda `<emisor>_<id>.<ext>` y deduce la extensión del contenido (`.pdf`, `.png`, `.jpg`, `.gif`, `.zip`,
  `.txt` si es texto UTF-8, `.bin` en otro caso).
* Las contraseñas se piden por teclado (`getpass`); mínimo 12 caracteres y que no estén en `diccionario.txt`.

## Demo y scripts

| Script | Qué hace |
|---|---|
| `scripts/demo.sh [foto.png]` | Flujo completo con `-v` (CA, altas, envío, recepción, replay rechazado). Pide las contraseñas; las sugeridas están en la cabecera del script. `PAUSE=1` espera un Enter antes de cada paso (capturas) |
| `scripts/stego_analysis.py foto.png [--runs 3]` | PSNR y chi-cuadrado sobre una foto real: LSB matching frente a LSB replacement |
| `scripts/dictionary_attack_demo.py` | Ataque de diccionario contra el almacén y robo de la BD y del keystore |

## Estructura

```
src/cripto_docs/
  crypto/    kdf (scrypt + HKDF), passwords, symmetric (AES-GCM), asymmetric (RSA-OAEP / PSS),
             keystore (claves privadas cifradas), envelope (sobre: cifrar + firmar)
  pki/       ca (CA propia, CSR), validation (cadena, vigencia, SAN, KeyUsage), revocation (CRL)
  stego/     lsb (LSB matching), permutation (ChaCha20), metrics (PSNR, chi-cuadrado)
  users/     db (SQLite parametrizado), policy (usuario y contraseña), service (registro y login)
  mailbox/   mailbox (carpeta no confiable), replay (ids de mensaje ya vistos)
  client/    client (une todo: es el único módulo que conoce todas las piezas)
  cli.py, config.py (solo parámetros), exceptions.py, logging_setup.py
tests/       una pasada por fase + test_attacks, test_db_theft, test_input_validation
```

## Decisiones de seguridad (resumen)

* Contraseñas: scrypt (N=2^17, r=8, p=1) con sal de 16 B por usuario; comparación en tiempo constante, mismo error
  para usuario inexistente y contraseña mala, y retardo exponencial tras 3 fallos.
* Del mismo scrypt salen, con HKDF y `info` distintos, el verificador de login y la clave del keystore: quien robe la
  BD no consigue la clave que cifra las claves privadas.
* Cada usuario tiene dos pares RSA-3072 (firma y cifrado), cada uno con su certificado X.509 de la CA propia.
* Un sobre lleva una DEK nueva por documento: el par (clave, nonce) no se repite. AAD de GCM: cabecera
  (emisor, destinatario, id, fecha) y clave envuelta. La firma cubre todo el sobre y se verifica antes de descifrar.
* Replay: id de 128 bit, registrado solo tras verificar; ventana de validez de 30 días.
* No hay red: es un solo programa con las piezas separadas (TLS queda fuera, como se dice en la memoria).
