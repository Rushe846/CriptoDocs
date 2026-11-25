#!/usr/bin/env bash
# Demo de la Fase 5 con -v para las capturas de la memoria.
#
#   scripts/demo.sh [foto.png]
#
# Ejecuta el flujo completo con la CLI: CA -> alta de alice y bob -> alice envía un documento oculto
# en un PNG -> bob lo recibe -> el atacante repite la imagen (replay) y se rechaza.
# Las contraseñas se teclean (getpass no las muestra). Valen estas, que cumplen la política:
#   CA:    ca-demo-frase-larga-1
#   alice: alice-demo-clave-larga-1
#   bob:   bob-demo-clave-larga-1
# Variables: PYTHON (intérprete), DATA (carpeta de datos; por defecto una temporal), PAUSE=1 (esperar Enter
# antes de cada paso, cómodo para capturar).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -z "${PYTHON:-}" ]]; then
  for candidate in "$ROOT/.venv/bin/python" "$ROOT/.venv/Scripts/python.exe" python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then PYTHON="$candidate"; break; fi
  done
fi
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

DATA="${DATA:-$(mktemp -d)}"
COVER="${1:-$DATA/portada.png}"
DOC="$DATA/informe.txt"
OUT="$DATA/recibidos"
CLI=("$PYTHON" -m cripto_docs -v --root "$DATA/datos")

step() {
  echo
  echo "### $1"
  shift
  local line="${*//$DATA/\$DATA}"
  echo "\$ ${line//$ROOT\//}"
  if [[ "${PAUSE:-0}" == "1" ]]; then read -r -p "(Enter para ejecutar) " _; fi
}

if [[ ! -f "$COVER" ]]; then
  "$PYTHON" - "$COVER" <<'PY'
import sys
import numpy as np
from PIL import Image
h, w = 600, 800
y, x = np.mgrid[0:h, 0:w]
rng = np.random.default_rng(1)
base = np.stack([x * 255 // w, y * 255 // h, (x + y) * 255 // (w + h)], axis=-1)
Image.fromarray(np.clip(base + rng.normal(0, 6, base.shape), 0, 255).astype(np.uint8)).save(sys.argv[1])
PY
fi
printf 'Informe confidencial: la clave del proyecto es 42.\n' > "$DOC"
echo "Datos de la demo en: $DATA   (portada: $COVER)"

step "1. La CA propia (su clave queda cifrada con la passphrase)" "${CLI[@]}" init-ca
"${CLI[@]}" init-ca

step "2. Alta de alice: scrypt + 2 pares RSA-3072 + 2 certificados X.509" "${CLI[@]}" register alice
"${CLI[@]}" register alice
step "3. Alta de bob" "${CLI[@]}" register bob
"${CLI[@]}" register bob

step "4. alice envía el documento: AES-256-GCM + RSA-OAEP + RSA-PSS, oculto en el PNG con LSB matching" \
  "${CLI[@]}" send --from alice --to bob --file "$DOC" --cover "$COVER"
"${CLI[@]}" send --from alice --to bob --file "$DOC" --cover "$COVER"

echo
echo "Buzón (carpeta pública y no confiable):"
ls -l "$DATA/datos/mailbox"
BOX_FILE="$(ls "$DATA/datos/mailbox" | head -n 1)"
cp "$DATA/datos/mailbox/$BOX_FILE" "$DATA/copia-del-atacante.png"   # el atacante copia la imagen

step "5. bob recoge, verifica certificado y firma, y descifra" "${CLI[@]}" receive --user bob --out "$OUT"
"${CLI[@]}" receive --user bob --out "$OUT"
echo
echo "Contenido recuperado:"
cat "$OUT"/alice_*.bin
cmp "$DOC" "$OUT"/alice_*.bin && echo "Idéntico al documento original."

step "6. Ataque de replay: el atacante vuelve a dejar la imagen copiada" \
  cp "copia-del-atacante.png" "buzón/replay.png"
cp "$DATA/copia-del-atacante.png" "$DATA/datos/mailbox/replay.png"
step "7. bob vuelve a recibir: el id del mensaje ya está registrado" "${CLI[@]}" receive --user bob --out "$OUT"
set +e
"${CLI[@]}" receive --user bob --out "$OUT"
status=$?
set -e
echo "Código de salida: $status (2 = hay mensajes rechazados)"
[[ $status -eq 2 ]] || { echo "ERROR: el replay debía rechazarse" >&2; exit 1; }
echo
echo "Demo terminada. Datos en $DATA"
