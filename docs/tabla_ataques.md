# Tabla de ataques

Cada ataque tiene su defensa, el módulo que la implementa y la prueba que lo demuestra
(`pytest` desde la raíz; los nombres son `fichero::test`).

## Los cuatro ataques de la memoria

| # | Ataque | Qué intenta el atacante | Defensa | Módulo | Prueba |
|---|---|---|---|---|---|
| 1 | **Replay** | Copiar la imagen del buzón (canal público) y volver a dejarla para que el destinatario repita la orden | Id de mensaje de 128 bit en la cabecera firmada; se registra en `replay.db` solo tras verificar firma y tag (no se pueden "quemar" ids con basura); ventana de validez de 30 días y borrado de ids antiguos | `mailbox/replay.py`, `crypto/envelope.py`, `client/client.py` | `test_attacks.py::test_replay_se_rechaza`, `test_replay.py::test_id_repetido_se_rechaza`, `::test_los_ids_antiguos_se_borran`, `test_envelope.py::test_expired_or_future_message_is_rejected`; demo: paso 6-7 de `scripts/demo.sh` |
| 2 | **Suplantación con un certificado válido de otro usuario** (el error de la P4) | Mallory tiene un certificado legítimo de la CA y firma como si fuera alice | Se valida la cadena con `PolicyBuilder`, la vigencia, BasicConstraints, KeyUsage, la CRL y que el SAN coincida con el usuario esperado (el emisor que declara el sobre); la firma RSA-PSS cubre el destinatario y la clave envuelta | `pki/validation.py`, `pki/ca.py`, `client/client.py` | `test_attacks.py::test_suplantacion_con_certificado_valido_de_otro_usuario`, `test_pki.py::test_certificate_of_another_user_is_rejected_even_with_valid_signature`, `::test_user_with_different_case_does_not_impersonate`, `test_envelope.py::test_signature_from_other_key_is_rejected` |
| 3 | **Robo de la BD y del keystore** | Llevarse `users.db` y `keystores/*.json`; diccionario offline contra el verificador; usar el verificador como clave | scrypt N=2^17 (128 MiB y ~0,4 s por intento) con sal de 16 B por usuario; el verificador y la clave del keystore salen de HKDF con `info` distintos (el verificador robado no abre el keystore); claves privadas cifradas con AES-256-GCM, ficheros 0600 (en POSIX; Windows no aplica esos permisos); política de 12+ caracteres y diccionario; retardo exponencial en el login | `crypto/passwords.py`, `crypto/kdf.py`, `crypto/keystore.py`, `users/` | `test_db_theft.py` (7 pruebas: el diccionario rompe una contraseña débil admitida, cortar el ataque antes de llegar a ella no la encuentra, el verificador y una clave al azar no abren el keystore, no hay claves en claro, y el coste por intento es el de scrypt); `test_passwords.py::test_el_verificador_guardado_no_sirve_como_clave_del_keystore`; `scripts/dictionary_attack_demo.py` |
| 4 | **Estegoanálisis** | Detectar que un PNG del buzón lleva un mensaje (chi-cuadrado de pares de valores) | LSB *matching* (±1 al azar con `os.urandom`) en vez de sobrescribir el bit; posiciones por permutación ChaCha20, derivadas de la propia imagen para la clave envuelta (el destinatario la localiza sin ningún secreto) y de la DEK para el resto del sobre; como mucho el 25 % de la capacidad. **No es la barrera**: aunque se detecte, el contenido sigue cifrado y firmado | `stego/lsb.py`, `stego/permutation.py`, `stego/metrics.py` | `test_stego.py`; medidas con `scripts/stego_analysis.py` (resultados abajo) |

### Resultado del ataque 4 (`cat_2.png`, 1003x672, 3 repeticiones; `scripts/stego_analysis.py cat_2.png --runs 3`)

| Ocupación | Método | PSNR (dB) | Valores cambiados | chi2/g.l. |
|---|---|---|---|---|
| 0 % (foto limpia) | - | inf | 0 % | 1.212,8 |
| 5 % (12.249 B) | LSB matching (proyecto) | 64,14 | 2,51 % | 1.163,8 |
| 5 % | LSB replacement | 64,17 | 2,49 % | 1.093,8 |
| 12,5 % (31.206 B) | LSB matching (proyecto) | 60,17 | 6,25 % | 1.098,6 |
| 12,5 % | LSB replacement | 60,17 | 6,25 % | 929,8 |
| 25 % (62.801 B) | LSB matching (proyecto) | 57,16 | 12,51 % | 1.001,3 |
| 25 % | LSB replacement | 57,16 | 12,51 % | 682,7 |

Caso real con el PDF de prueba (`Informe_Operacion_Donut.pdf`, 30.793 B) enviado de alice a bob con la CLI: ocupa el
6,2 % de los valores (126.271 de 2.022.048 cambiados, siempre ±1), PSNR 60,18 dB, el texto no aparece en claro ni en
el fichero ni en los píxeles (`scripts/inspect_stego.py`) y bob lo recupera idéntico byte a byte.

Lectura: el PSNR (> 57 dB en el peor caso, con un cambio máximo de ±1) es el mismo en los dos métodos y no
distingue nada. El chi-cuadrado sí: con replacement el estadístico baja de forma sostenida conforme se oculta
más (1.093,8 → 929,8 → 682,7, un -44 % al 25 %) porque el método iguala los pares (2k, 2k+1); con matching
apenas se mueve (1.163,8 → 1.098,6 → 1.001,3, un -17 % al 25 %), y la distancia entre ambos crece con la
ocupación. Dos ejecuciones independientes del script dan prácticamente lo mismo (682,1 y 682,7 en replacement;
1.016,2 y 1.001,3 en matching), así que el resultado es reproducible.

Limitaciones, para decirlas en la defensa: el p-valor sale `<0,0001` en todas las filas, incluida la foto
limpia (una foto real tiene un histograma muy poco uniforme), así que la evidencia es la tendencia de
chi2/g.l. y no el p. Y el *matching* del proyecto no es puro: para no cambiar el valor `>> 2` (del que depende
la permutación donde se esconde la clave envuelta), los valores que acaban en 0 o 3 (mod 4) solo pueden
cambiar en un sentido, igual que en replacement. Eso explica que el matching baje algo y no nada. Nada de
esto hace el método indetectable: un estegoanálisis más fuerte (RS, SPA o aprendizaje automático) detecta
LSB matching al 25 % de ocupación.

El resultado depende de la imagen: con una foto de 2000x1333 la bajada fue del -43 % (replacement) frente a un -6 %
(matching), y con `cat.png` (421x436) el chi2/g.l. de matching incluso subió. Además, la imagen del buzón pesa bastante
más que la portada: el ruido del LSB no se comprime en PNG (`cat_2.png`: 351 KB en RGB sin ocultar, 558 KB con el PDF de
30 KB y 643 KB con 62 KB) y pasa de RGBA a RGB. Quien tenga la portada original puede notar el cambio de tamaño y de
modo y ver qué píxeles cambiaron (`scripts/inspect_stego.py`), así que la portada no debe ser una imagen pública ni
reutilizarse. No afecta a la confidencialidad: el contenido sigue cifrado.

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
| CRL caducada (vale 7 días) | Falla cerrado: no se acepta ningún certificado hasta reemitirla con `python -m cripto_docs refresh-crl` | `test_pki.py::test_expired_crl_fails_closed_and_refresh_fixes_it`, `test_attacks.py::test_una_crl_caducada_se_rechaza_y_refresh_la_renueva` |
| Nombres de usuario raros | `InvalidInputError`; nada sale de la carpeta de datos | `test_input_validation.py` (nombres), `test_passwords.py::test_usuarios_no_validos`, `test_login.py::test_inyeccion_sql_no_funciona` |
| JPEG en vez de PNG | `UnsupportedImageError` | `test_attacks.py::test_jpeg_en_vez_de_png`, `test_stego.py::test_jpeg_rechazado`, `test_input_validation.py` |
| Mensaje que no cabe | `CapacityError` | `test_attacks.py::test_mensaje_que_no_cabe`, `test_input_validation.py::test_mensaje_que_no_cabe_por_el_limite_de_ocupacion` |
| PNG alterado en el buzón | No se entrega nada | `test_attacks.py::test_png_alterado_no_se_entrega` |
| Tamaños y vacíos: documento > 1 MiB, imagen > 32 MiB, bomba de descompresión, PNG truncado, sobre vacío | Error propio, sin consumir memoria | `test_input_validation.py` |