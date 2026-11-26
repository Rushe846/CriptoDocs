# Tabla de ataques

Cada ataque tiene su defensa, el módulo que la implementa y la prueba que lo demuestra
(`pytest` desde la raíz; los nombres son `fichero::test`).

## Los cuatro ataques de la memoria

| # | Ataque | Qué intenta el atacante | Defensa | Módulo | Prueba |
|---|---|---|---|---|---|
| 1 | **Replay** | Copiar la imagen del buzón (canal público) y volver a dejarla para que el destinatario repita la orden | Id de mensaje de 128 bit en la cabecera firmada; se registra en `replay.db` solo tras verificar firma y tag (no se pueden "quemar" ids con basura); ventana de validez de 30 días y borrado de ids antiguos | `mailbox/replay.py`, `crypto/envelope.py`, `client/client.py` | `test_attacks.py::test_replay_se_rechaza`, `test_replay.py::test_id_repetido_se_rechaza`, `::test_los_ids_antiguos_se_borran`, `test_envelope.py::test_expired_or_future_message_is_rejected`; demo: paso 6-7 de `scripts/demo.sh` |
| 2 | **Suplantación con un certificado válido de otro usuario** (el error de la P4) | Mallory tiene un certificado legítimo de la CA y firma como si fuera alice | Se valida la cadena con `PolicyBuilder`, la vigencia, BasicConstraints, KeyUsage, la CRL y que el SAN coincida con el usuario esperado (el emisor que declara el sobre); la firma RSA-PSS cubre el destinatario y la clave envuelta | `pki/validation.py`, `pki/ca.py`, `client/client.py` | `test_attacks.py::test_suplantacion_con_certificado_valido_de_otro_usuario`, `test_pki.py::test_certificate_of_another_user_is_rejected_even_with_valid_signature`, `::test_user_with_different_case_does_not_impersonate`, `test_envelope.py::test_signature_from_other_key_is_rejected` |
| 3 | **Robo de la BD y del keystore** | Llevarse `users.db` y `keystores/*.json`; diccionario offline contra el verificador; usar el verificador como clave | scrypt N=2^17 (128 MiB y ~0,4 s por intento) con sal de 16 B por usuario; el verificador y la clave del keystore salen de HKDF con `info` distintos (el verificador robado no abre el keystore); claves privadas cifradas con AES-256-GCM, ficheros 0600; política de 12+ caracteres y diccionario; retardo exponencial en el login | `crypto/passwords.py`, `crypto/kdf.py`, `crypto/keystore.py`, `users/` | `test_db_theft.py` (7 pruebas: el diccionario rompe una contraseña débil admitida, una fuera del diccionario no cae, verificador y claves al azar no abren el keystore, no hay claves en claro, coste por intento); `test_passwords.py::test_el_verificador_guardado_no_sirve_como_clave_del_keystore`; `scripts/dictionary_attack_demo.py` |
| 4 | **Estegoanálisis** | Detectar que un PNG del buzón lleva un mensaje (chi-cuadrado de pares de valores) | LSB *matching* (±1 al azar con `os.urandom`) en vez de sobrescribir el bit; posiciones por permutación ChaCha20 con clave de la DEK; como mucho el 25 % de la capacidad. **No es la barrera**: aunque se detecte, el contenido sigue cifrado y firmado | `stego/lsb.py`, `stego/permutation.py`, `stego/metrics.py` | `test_stego.py`; medidas con `scripts/stego_analysis.py` (resultados abajo) |

### Resultado del ataque 4 (`cat_2.png`, 1003x672, 3 repeticiones; `scripts/stego_analysis.py cat_2.png --runs 3`)

| Ocupación | Método | PSNR (dB) | Valores cambiados | chi2/g.l. |
|---|---|---|---|---|
| 0 % (foto limpia) | - | inf | 0 % | 1.212,8 |
| 5 % (12.249 B) | LSB matching (proyecto) | 64,15 | 2,50 % | 1.163,5 |
| 5 % | LSB replacement | 64,14 | 2,50 % | 1.094,7 |
| 12,5 % (31.206 B) | LSB matching (proyecto) | 60,17 | 6,25 % | 1.096,4 |
| 12,5 % | LSB replacement | 60,17 | 6,25 % | 928,2 |
| 25 % (62.801 B) | LSB matching (proyecto) | 57,16 | 12,50 % | 1.002,2 |
| 25 % | LSB replacement | 57,16 | 12,49 % | 684,4 |

Caso real con el PDF de prueba (`Informe_Operacion_Donut.pdf`, 30.793 B) enviado de alice a bob con la CLI: ocupa el
6,2 % de los valores (126.271 de 2.022.048 cambiados, siempre ±1), PSNR 60,18 dB, el texto no aparece en claro ni en
el fichero ni en los píxeles (`scripts/inspect_stego.py`) y bob lo recupera idéntico byte a byte.

Lectura: el PSNR (> 57 dB, cambio de ±1) es el mismo en los dos métodos y no distingue nada. El chi-cuadrado sí:
con replacement el estadístico baja un 44 % al 25 % de ocupación porque iguala los pares (2k, 2k+1); con matching
baja un 17 %, es decir, **resiste mejor pero no es invisible a este test**. Limitaciones, para decirlas en la defensa:
(1) el p-valor sale `<0,0001` en todas las filas, incluida la imagen limpia (su histograma tiene muy poca uniformidad
entre pares), así que la evidencia es la tendencia de chi2/g.l. y no el p; (2) el *matching* del proyecto no es puro:
para no cambiar el valor `>> 2` (la clave de las posiciones de la clave envuelta depende de ello) los valores que
acaban en 0 o 3 (mod 4) solo pueden cambiar en un sentido, como en replacement, y eso explica que no llegue a ser
indetectable; (3) la ocupación está limitada al 25 % y el resultado depende de la imagen: con una foto de 2000x1333
la bajada fue del -43 % (replacement) frente a un -6 % (matching), y con `cat.png` (421x436) el chi2/g.l. de
matching incluso subió; (4) la esteganografía no es la barrera: aunque se detecte, el contenido sigue cifrado y firmado;
(5) la imagen del buzón pesa bastante más que la portada: el ruido del LSB no se comprime en PNG (`cat_2.png`: 351 KB en
RGB sin ocultar, 558 KB con el PDF de 30 KB y 643 KB con 62 KB) y además pasa de RGBA a RGB. Quien tenga la portada
original puede notar el cambio de tamaño y de modo y ver qué píxeles cambiaron (`scripts/inspect_stego.py`), así que la
portada no debe ser una imagen pública ni reutilizarse. No afecta a la confidencialidad: el contenido sigue cifrado.

## Pruebas negativas que pide el enunciado

| Caso | Qué debe pasar | Prueba |
|---|---|---|
| Modificar el ciphertext o la cabecera (AAD) | `IntegrityError`; no se devuelve contenido | `test_envelope.py::test_single_bit_flip_in_body_is_rejected`, `::test_valid_signature_but_modified_ciphertext_fails_gcm`, `::test_valid_signature_but_modified_header_fails_gcm_aad`, `test_symmetric.py::test_any_single_bit_flip_is_rejected` |
| Modificar el tag | Se rechaza (el tag es parte del blob GCM) | `test_symmetric.py::test_any_single_bit_flip_is_rejected` |
| Modificar la firma o firmar con otra clave | `SignatureVerificationError` antes de descifrar | `test_asymmetric.py::test_pss_modified_signature_is_rejected`, `test_envelope.py::test_signature_from_other_key_is_rejected` |
| Clave incorrecta | Falla el desenvolver OAEP / el tag GCM | `test_envelope.py::test_wrong_dek_is_rejected`, `::test_third_party_cannot_unwrap`, `test_keystore.py::test_wrong_key_is_rejected` |
| Contraseña incorrecta | Error genérico, igual que usuario inexistente, y retardo creciente | `test_login.py::test_contrasena_incorrecta`, `::test_usuario_inexistente_da_el_mismo_error_que_contrasena_mala`, `::test_el_retardo_crece_de_forma_exponencial_hasta_un_maximo`, `test_attacks.py::test_contrasena_incorrecta` |
| Repetir un mensaje | `ReplayError` | ataque 1 |
| Certificado correcto / de otro usuario / caducado / de otra CA / revocado | Solo el primero pasa | `test_pki.py::test_valid_sign_and_enc_certificates`, `::test_certificate_of_another_user_is_rejected_even_with_valid_signature`, `::test_expired_certificate_is_rejected`, `::test_certificate_from_another_ca_is_rejected`, `::test_revoked_certificate_is_rejected`, `test_attacks.py::test_no_se_envia_a_un_certificado_revocado` |
| Nombres de usuario raros | `InvalidInputError`; nada sale de la carpeta de datos | `test_input_validation.py` (nombres), `test_passwords.py::test_usuarios_no_validos`, `test_login.py::test_inyeccion_sql_no_funciona` |
| JPEG en vez de PNG | `UnsupportedImageError` | `test_attacks.py::test_jpeg_en_vez_de_png`, `test_stego.py::test_jpeg_rechazado`, `test_input_validation.py` |
| Mensaje que no cabe | `CapacityError` | `test_attacks.py::test_mensaje_que_no_cabe`, `test_input_validation.py::test_mensaje_que_no_cabe_por_el_limite_de_ocupacion` |
| PNG alterado en el buzón | No se entrega nada | `test_attacks.py::test_png_alterado_no_se_entrega` |
| Tamaños y vacíos: documento > 1 MiB, imagen > 32 MiB, bomba de descompresión, PNG truncado, sobre vacío | Error propio, sin consumir memoria | `test_input_validation.py` |
