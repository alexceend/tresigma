# tresigma: preparacion para un lanzamiento publico (seguridad, legal, producto)

Fecha del analisis: 2026-12-18. Base: `master` en `abafb7e` (66 commits). Solo lectura de codigo y fuentes publicas. **Nada se ejecuto en hardware ni en Azahar; no se envio trafico a Signal; no se usaron credenciales.**

Etiquetas de cada afirmacion:
- `[verificado en codigo: ruta:linea]` verificado leyendo este repositorio (o, si se dice, un checkout local de libsignal).
- `[verificado en fuente publica: URL]` pagina o fichero **leido de verdad** en esta sesion.
- `[inferido]` razonamiento propio o dato de segunda mano (incluye extractos de buscador que no se llegaron a leer; la URL va como pista); confirmarlo antes de apoyarse en el.

`docs/security-audit.md` (escrito sobre `7c5af5a`) esta **desactualizado**: varios hallazgos ya estan corregidos (ver 1.0). Este documento lo sustituye como foto actual; el audit queda como historico.

---------------------------------------------------------------------------------------------------

## 0. Veredicto (leer esto primero)

**No puede lanzarse como producto publico general hasta que se cumplan los bloqueantes P0 de la seccion 2.** Una beta publica etiquetada "experimental, no oficial" es defendible en cuanto se cierren P0-1 a P0-6 (~10 dias de trabajo, todo sin hardware salvo la medicion de Argon2).

Bloqueantes, en una linea cada uno:
1. **Nombre e icono** imitan a Signal (el icono es una burbuja "estilo Signal" con sigma, commit `ed71a69`). Signal pidio en 2016 que un cliente no usara ni su nombre ni sus servidores [verificado en fuente publica: https://github.com/LibreSignal/LibreSignal/issues/37]. Hay que cambiar el icono y acompanar el nombre con un descargo de afiliacion.
2. **`diag.txt` en claro puede contener ACIs de contactos** (la doc del propio codigo dice que no). Hay que eliminarlo, cifrarlo o redactarlo (2.1).
3. **Cambio de clave de un contacto**: hoy los mensajes entrantes se acusan y se descartan en silencio y el contacto queda inenviable, sin numeros de seguridad ni aviso (S4 sigue abierto).
4. **Cumplimiento AGPL del binario**: no hay oferta de fuente en la app ni en el .3dsx, el fichero de avisos tiene filas "por verificar", y `vendor/` (libsignal) no esta en el repo.
5. **Cadena de suministro**: `cargo deny` y `cargo audit` nunca se han ejecutado; no hay hashes publicados ni build reproducible.
6. **Pila TLS**: mbedtls 2.28.8 esta fuera de soporte **y** 3.6 LTS tampoco es el destino correcto (ver 1.4): hay que decidir wolfSSL u otra via antes de comprometerse a mantener el producto.

Lo que **si** esta bien hoy (verificado): cifrado en reposo con Argon2id + ChaCha20-Poly1305 con AAD por ruta, TLS con fijacion de CA, hostname y timeouts, `panic=abort`, parser de WebSocket con limites en 32 bits, decodificador de audio en Rust con topes, sin telemetria, RNG que falla cerrado. Detalle en 1.0.

---------------------------------------------------------------------------------------------------

## 1. Modelo de amenazas actual

### 1.0 Estado real de los hallazgos del audit antiguo

| Audit | Estado hoy | Prueba |
|---|---|---|
| S1 `account.json` en claro | Corregido: todo pasa por `EncStorage` salvo `keys`, `settings`, `unlock_fails`. `Account` es `ZeroizeOnDrop` y **para cuentas nuevas** ya no guarda AEP ni material PNI privado; un `account.json` antiguo conserva esos campos hasta re-vincular (nada lo reescribe). Sigue guardando el numero de telefono (`number`) dentro del fichero cifrado | [verificado en codigo: tresigma-core/src/crypt.rs:30], [verificado en codigo: tresigma-core/src/flow.rs:15-34] |
| S2 store sin integridad | Corregido en contenido (AEAD con ruta como AAD). No corregido: rollback/borrado, nombres y tamanos | [verificado en codigo: tresigma-core/src/crypt.rs:1-9] |
| S3 TLS | Corregido: hostname con error cerrado, deadlines de conexion (10 s) y handshake (15 s), perfil X.509 explicito, verificacion posterior. Sigue: mbedtls 2.28.8 | [verificado en codigo: tresigma/src/tls.c:24,59,73-100] |
| S5 parsers 32 bits | Corregido: `wire_len` con `usize::try_from`, tope de mensaje 2 MiB, control frames validados, `Sec-WebSocket-Accept` | [verificado en codigo: tresigma-core/src/wire.rs:5-60], [verificado en codigo: tresigma/src/net.rs:79-87] |
| C: faad2/minimp3 | Eliminados; symphonia 0.6.1 fijado `=0.6.1`, topes de entrada 8 MiB, 120 s, 64 errores | [verificado en codigo: tresigma-dec/src/lib.rs:11-13] |
| `panic=abort` | Hecho en release | [verificado en codigo: tresigma/Cargo.toml:34-38] |
| S4 TOFU sin UX | **Abierto** (2.1 P0-3) | [verificado en codigo: tresigma-core/src/store.rs:137-139], [verificado en codigo: tresigma-core/src/receive.rs:252] |
| S7 supply chain | Parcial: `fetch-vendor.sh` y `check-release.sh` existen; `rev` no en Cargo.toml (el lock manda); deny/audit nunca corridos | [verificado en codigo: scripts/check-release.sh:48-49], [verificado en codigo: deny.toml:8] |
| Per-tick `OsRng.unwrap_err()` | Mitigado con sonda previa; sigue habiendo un IPC a Process9 por fotograma | [verificado en codigo: tresigma/src/real.rs:467] |

### 1.1 Activos y adversarios

Activos: claves de identidad ACI/PNI y contrasena del dispositivo vinculado (en `account.json` cifrado), sesiones/prekeys, historial (hasta 200 mensajes por hilo, `MAX_THREAD_MESSAGES`) [verificado en codigo: tresigma-core/src/store.rs:17], nombres de contactos y fotos de perfil, y la **identidad social** (a quien escribes y cuando).

Adversarios: A1 ladron de SD/consola (apagada); A2 contacto malicioso (mensajes/adjuntos); A3 atacante de red; A4 malware homebrew/CFW con acceso a SD o a RAM; A5 servidor/Signal (metadatos, bloqueo); A6 el propio usuario (reloj mal puesto, passphrase debil).

### 1.2 SD o consola robada (A1)

- Contenido: protegido si la passphrase es fuerte. Cada fichero lleva AEAD con nonce aleatorio de 96 bits y AAD `"tresigma/file/v1\0"+ruta`, asi que no se pueden intercambiar ficheros [verificado en codigo: tresigma-core/src/crypt.rs:1-9]. El tamper del header de KDF falla la autenticacion (los 29 primeros bytes son AAD) [verificado en codigo: tresigma-core/src/crypt.rs:70-95].
- **Ataque offline**: el unico limite es Argon2id m=4 MiB, t=3, p=1 [verificado en codigo: tresigma-core/src/crypt.rs:44] y el minimo de 8 caracteres [verificado en codigo: tresigma-core/src/crypt.rs:37]. El backoff de la UI es irrelevante para quien copia la SD: `unlock_fails` esta en claro y se puede borrar [verificado en codigo: tresigma-core/src/crypt.rs:30]. Valoracion:
  - 4 MiB es muy inferior a lo que recomienda OWASP hoy (orden de 19 MiB, t=2) [inferido; contrastar con la hoja de OWASP Password Storage]. En un PC, 4 MiB x 3 pasadas son del orden de 10-30 ms por intento y nucleo [inferido].
  - Orden de magnitud [inferido]: 8 letras minusculas (2x10^11) = ~100 anos-nucleo (meses con cientos de nucleos o varias GPU; el estado de 4 MiB limita el paralelismo en GPU); 8 alfanumericas aleatorias (2x10^14) es inviable por fuerza bruta. **El riesgo real son las contrasenas humanas**: un diccionario con patrones comunes se agota en minutos. Por eso: frase de 4-5 palabras diceware (~51-64 bits) o 12+ caracteres aleatorios, y un medidor/lista de contrasenas comunes en la UI.
  - Coste real en 3DS: **no medido**. En Azahar (Old 3DS, 100 % reloj) 945 ms para 4 MiB/t=3 [verificado en codigo: docs/encrypted-storage.md]; Azahar no modela la cache y los fallos de cache reales cuestan ~15x [verificado en codigo: docs/hw-results/README.md, fila "Fallo de cache"]. Esa cifra de 15x es un microbenchmark de fallo de cache, no un factor de carga completa; las cargas reales medidas dan 1.13-1.27x (JPEG/PNG/AES), 1.45-1.6x (Opus) y 2.2-2.5x (decodificadores AAC/MP3 y bucle ALU) [verificado en codigo: docs/hw-results/README.md, tabla]. Estimacion para Argon2 4 MiB/t=3: **~2.4 s (x2.5 sobre los 945 ms de Azahar), hasta ~4 s si pesan los fallos de cache** [inferido]. Nadie lo ha medido en consola. El coste escala con `m*t`: m=16 MiB, t=1 seria ~1.33x el actual (~3.2 s); m=19 MiB, t=2 (OWASP) ~3.2x (~7.6 s, demasiado) [inferido]. Con un desbloqueo aceptable <=4 s lo razonable es m=16 MiB, t=1, medido en consola
- Metadatos en claro en la SD: los nombres `msg/<aci>`, `ses/<aci>.<dev>`, `rid/<aci>.<dev>` son los ACIs de los contactos [verificado en codigo: tresigma-core/src/store.rs:4,112 (`addr_file`), tresigma-core/src/crypt.rs:25]; FAT expone tamanos y fechas de modificacion, es decir **grafo social y ritmo de actividad por contacto**. Tambien en claro: `settings`, `unlock_fails`, `keys` (parametros KDF) [verificado en codigo: tresigma-core/src/crypt.rs:30].
- **Rollback/borrado** de un fichero cifrado no se detecta (documentado) [verificado en codigo: tresigma-core/src/crypt.rs:6-9]. Consecuencias concretas: restaurar un `ses/<aci>.1` viejo provoca desincronizacion y, peor, **reutilizacion de claves de mensaje**; borrar `klr_used/*` anula la comprobacion de base-key de Kyber [verificado en codigo: tresigma-core/src/store.rs:211 (`klr_used/{id}`)]. Requiere acceso de escritura a la SD (A1 activo o A4). Mitigacion en 3 (P2-3).
- `settings` en claro y editable: el idle-lock esta acotado a 0.1..60 min [verificado en codigo: tresigma/src/real.rs:250-251], pero `receipts.*` y `calls.auto_decline` se pueden cambiar sin autenticacion; impacto bajo.
- Borrado seguro: **no existe en FAT/SD con wear levelling**. La migracion sobrescribe con ceros "best effort" [verificado en codigo: tresigma-core/src/crypt.rs:220]. Lo que se le dice al usuario: "borrar una conversacion no garantiza que desaparezca de la tarjeta; la proteccion real es la passphrase; para destruir los datos, destruir/reformatear la SD y desvincular el dispositivo desde el movil". Con el contenedor cifrado, destruir `keys` equivale a borrar todo (crypto-shredding) [inferido, pero es consecuencia directa del diseno].

### 1.3 Contacto malicioso (A2): parsers

Los datos del par entran por: protobuf (prost), `AttachmentPointer`, adjuntos descifrados (HMAC verificado antes de descifrar, tope 4 MiB) [verificado en codigo: tresigma-media/src/cipher.rs:11,30-34], JPEG/PNG, notas de voz AAC/MP3, avatares y perfiles (AES-GCM).

| Parser | Lenguaje | Tope | Riesgo residual |
|---|---|---|---|
| WebSocket + protobuf manual | Rust, seguro | frame 1 MiB, mensaje 2 MiB | bajo; fuzz target solo para `wire` [verificado en codigo: fuzz/fuzz_targets/wire.rs] |
| prost (envelope, Content, profile) | Rust | por tamano de frame | bajo; sin fuzz propio |
| JPEG: `jpeg-decoder` 0.3.2 **parcheado** en `third_party` | Rust (con `unsafe` SIMD solo en host) | 16 MP, 2 MP progresivo [verificado en codigo: tresigma-media/src/decode.rs:6-8] | bajo-medio: el diff contra upstream es de una linea (vease 2.1); falta fuzz |
| PNG: crate `png` 0.18 | Rust | 16 MiB PNG, MP | bajo-medio |
| AAC/MP3/M4A: symphonia 0.6.1 | Rust | 8 MiB, 120 s, 64 errores | bajo; hubo un overflow en `stts` solo con overflow-checks [verificado en codigo: docs/decoder-evaluation.md] |
| Encoder MP3 shine (LGPL, C) | C | entrada = **microfono propio**, no datos del par | bajo (no procesa datos hostiles) [verificado en codigo: tresigma/Cargo.toml:14, tresigma-mp3/build.rs] |
| libopus 1.5.2 (C) | C | **no esta en la app**: solo en `tresigma-audio`/`tresigma-calls` (demos) | N/A hoy; vuelve a ser C hostil si se anaden llamadas [verificado en codigo: tresigma/Cargo.toml:7-17] |
| mbedtls 2.28.8 (C) | C | datos del servidor | ver 1.4 |

Agravante de plataforma: el homebrew de 3DS no ofrece ASLR ni garantias de NX [inferido; heredado del audit antiguo], asi que un bug de memoria en C es ejecucion de codigo. Por eso el unico C expuesto a bytes ajenos es **mbedtls** (y el glue `tls.c`). Nota: el sha1 de WebSocket usa `mbedtls_sha1_ret` (inocuo).

Confusiones logicas por contacto (no memoria):
- Spam/llamadas: cualquier remitente crea hilo y linea de historial; **no hay funcion de bloqueo ni "solicitud de mensaje"**: busqueda de `block` en `receive/engine/send/profile/flow` solo devuelve `block_on` [verificado en codigo: grep, tresigma-core/src]. Un desconocido puede llenar las 200 entradas de un hilo (el recorte es por hilo) y gastar la SD de otros hilos creando muchos hilos [inferido]. Los desconocidos con sealed sender son aceptados si el certificado valida [verificado en codigo: tresigma-core/src/receive.rs:121-140].
- Deduplicacion por `(ts, outgoing)` con timestamp elegido por el remitente (audit s5) [inferido; heredado del audit antiguo, no reverificado].
- Sesion >192 KiB se rechaza para siempre (DoS silencioso por conversacion) [verificado en codigo: tresigma-core/src/store.rs:16,151].

### 1.4 Atacante de red y pila TLS (A3)

Hoy [verificado en codigo: tresigma/src/tls.c:24-100]: TLS 1.2 minimo, solo 3 suites AEAD ECDHE-RSA, `VERIFY_REQUIRED`, **una sola CA fijada** (`signal_root_ca.der`, RSA-4096, valida hasta 2032-01-24), perfil explicito SHA-256+/RSA>=2048/P-256,P-384, hostname fail-closed, comprobacion de resultado de verificacion, DNS por el resolvedor del sistema sin timeout (documentado en la cabecera del fichero). Sin reanudacion de sesion. La semilla del DRBG viene de `PS_GenerateRandomBytes` y falla cerrado [verificado en codigo: tresigma/src/tls.c:33,51].

**Situacion TLS de Signal** (clave para decidir libreria):
- El servidor tiene hoy un leaf **Ed25519**; con clientes que no ofrecen firmas ECDSA/Ed25519 sirve un leaf RSA. Por eso la app ofrece solo suites ECDHE-RSA [verificado en codigo: PLAN.md:54 (resultado de fase 0), tls.c:72 comentario].
- libsignal (checkout de cargo, `97801d2`) ya fija **dos raices**: `signal.cer` (RSA, hasta 2032-01-24) y `signal-ed25519.cer` (hasta 2036-06-16), y su cliente anade Ed25519 al principio de las preferencias de firma [verificado en codigo: ~/.cargo/git/checkouts/libsignal-*/97801d2/rust/net/src/certs.rs:8-13, rust/net/infra/src/tcp_ssl.rs:208-232]. En el audit previo se menciono ademas una raiz ML-DSA-87 con fecha futura [inferido; heredado del audit antiguo].
- Inferencia: **la ruta RSA es un fallback de compatibilidad que Signal puede retirar sin aviso**. Si lo hace, mbedtls 2.28 y 3.x (sin Ed25519 en X.509) dejan de conectar [inferido; mbedtls no soporta Ed25519 en X.509 segun la fase 0 de este proyecto con 2.28; no verificado para 3.6/4.x].

**Opciones**:

| Opcion | Estado de soporte | Ed25519 | Coste | Veredicto |
|---|---|---|---|---|
| mbedtls 2.28.8 (actual) | Fuera de soporte: la rama prometia soporte "hasta fin de 2024"; 2.28.10 es la ultima [inferido; resultados de busqueda: las notas de 2.28.0 decian soporte "hasta fin de 2024" y 2.28.10 seria la ultima; un tercero da EOL 2025-03-24, no confirmado] | no | 0 | No aceptable para release. |
| mbedtls 3.6 LTS | Correcciones "al menos hasta marzo 2027" [verificado en fuente publica: https://www.trustedfirmware.org/blog/mbed-tls-3-6-0-lts, "3 anos" desde 2024-03, sin fecha explicita] | no [inferido] | 4-6 d (portar `tls.c`, compilar para armv6k, tamano) | **Callejon sin salida**: caduca en ~3 meses y no resuelve Ed25519. |
| mbedtls 4.x (LTS nuevo) | Anuncio: 3.6 es "la ultima 3.x"; 4.0 migra a PSA y elimina la mayoria de `mbedtls_*` de cripto, X.509/TLS casi igual [verificado en fuente publica: https://lists.trustedfirmware.org/archives/list/mbed-tls@lists.trustedfirmware.org/thread/RHZSQLKCBOPDXS7NFKY5FATMTBYV7D5J]. Fecha de soporte de 4.1 LTS: una fuente de busqueda dice hasta marzo 2029, **no verificada** | no [inferido] | 7-10 d, API nueva (PSA), sin portlib de devkitPro | Posible, pero no resuelve Ed25519. |
| **wolfSSL 5.9.4** | Mantenimiento activo [inferido] | **si, verificado en este proyecto**: negocia TLS 1.3, verifica el leaf Ed25519 directo, 101 en el WebSocket, 587 KB, ~3 KB de heap extra por sesion [verificado en codigo: PLAN.md:54, phase0] (requiere `WOLFSSL_SP_4096`). Licencia GPLv3 (o comercial) [verificado en fuente publica: https://raw.githubusercontent.com/wolfSSL/wolfssl/master/LICENSING], compatible con AGPL-3.0 por el s13 de GPLv3 [inferido] | 5-8 d | **Recomendada**: la unica con prueba empirica de funcionar con el servidor actual y futuro. |

Decision recomendada: **migrar a wolfSSL (TLS 1.3, ambas raices fijadas, Ed25519)** y mantener la ruta mbedtls solo como fallback temporal. Prueba de aceptacion en 4 (R-4). Regla: no invertir en mbedtls 3.6.

Mas riesgos de red:
- Plan de contingencia de la raiz RSA: fecha dura 2032; la Ed25519 llega a 2036 [verificado en codigo: certs.rs:8-13]. Cualquier migracion debe fijar ambas.
- La contrasena del dispositivo va ahora en la cabecera `Authorization`, no en la URL [verificado en codigo: tresigma-core/src/engine.rs:79-86], bien.
- Sin fijacion del leaf (solo raiz): aceptable, es lo que hace libsignal.

### 1.5 Reloj y confianza en el tiempo

- La validez de certificados usa el RTC de la consola (`MBEDTLS_HAVE_TIME_DATE` definido) [verificado en codigo: /opt/devkitpro/portlibs/3ds/include/mbedtls/config.h:147]. Reloj en el pasado (la 3DS vuelve a 2000-01-01 si se pierde la pila/reinicio de fecha [inferido]): el handshake falla con "certificate not yet valid": fail-closed, pero el mensaje que ve el usuario es tecnico [verificado en codigo: tresigma/src/tls.c: `fail()` devuelve texto de mbedtls].
- Reloj atacado hacia atras: permite aceptar un leaf **expirado** firmado por la CA de Signal; hace falta una clave de leaf robada/filtrada. Riesgo bajo.
- Otros consumidores del reloj: caducidad del certificado de remitente en sealed sender [verificado en codigo: tresigma-core/src/receive.rs:100-130 (`ctx.now`)] y marcas de tiempo de mensajes enviados (`now_ms`). Un reloj muy desviado hace que los mensajes salgan con fecha rara y que el movil los ordene mal; con reloj en el futuro, mensajes desaparecibles podrian expirar mal [inferido].
- Propuesta (P1-6): suelo de tiempo compilado (fecha de build): si `ahora < build`, aviso "Reloj incorrecto: ajusta la fecha en Ajustes de la consola" **antes** de intentar TLS; opcional: tras un handshake que solo falle por EXPIRED/NOT_YET_VALID, mostrar el desfase sin ofrecer saltarselo (nunca confiar en un `Date:` no autenticado).

### 1.6 Entropia y el shim de `getrandom`

Cadena [verificado en codigo: ~/.cargo/git/checkouts/shim-3ds-81153c1e46723db0/*/src/lib.rs:12-70]: `getrandom` (libc) -> `psInit()` en **cada llamada** -> `PS_GenerateRandomBytes(buf, buflen)`; error -> `-1` + errno. `getrandom` de Rust y `std` (HashMap) usan este shim; la app, ademas, usa `PS_GenerateRandomBytes` directo para el DRBG de mbedtls [verificado en codigo: tresigma/src/tls.c:33]. No hay relleno con hora ni `/dev/urandom` (audit s2, coherente con el shim leido).

Calidad: segun 3dbrew el comando `ps:ps GenerateRandomBytes` (0x000D0042) usa un generador FIPS 186-2 apendice 3 basado en SHA-1, con round trip a Process9 [inferido; extracto de buscador, la pagina devolvio 403: https://www.3dbrew.org/wiki/PSPXI:GenerateRandomBytes]. Es un DRBG de hardware de Nintendo, no auditado independientemente [inferido]. Defensa en profundidad propuesta (P2-5): derivar claves de larga vida como `HKDF(PS_bytes || tick counter || tiempos de toque || bytes de PS adicionales)`; no cuesta nada y degrada con gracia si PS fuese predecible.

**Congelacion por lectura de 1 byte (reportada, no reproducida aqui)**. En el shim no hay tratamiento especial de `buflen=1` [verificado en codigo: shim lib.rs:22-30]; devuelve `buflen`. No he podido reproducirlo (sin Azahar ni hardware en esta tarea) y **tampoco aparece en el historial de git**: el unico commit sobre el RNG es `96e1b71` (sonda `try_fill_bytes` de 32 bytes antes de cada tick), cuyo mensaje no menciona un cuelgue [verificado en codigo: git show 96e1b71]. La causa debe pedirse a quien lo vio. Hipotesis ordenadas por probabilidad [inferido]:
1. **El bug esta en Azahar** (implementacion HLE de `ps:ps` con tamano no multiplo de 4/alineacion del buffer estatico del IPC). Test: arnes de 20 lineas que llame `PS_GenerateRandomBytes` con n=1,2,3,4,5,8,16,32,33 con `Instant` y deadline; si n=1 cuelga y n=4 no, es la emulacion. En hardware real podria no ocurrir: **hay que probarlo en consola real antes de confiar**.
2. Interaccion con el bucle de llamadas: `getrandom` de Rust reintenta en `EINTR`/lectura corta; el shim nunca devuelve 0, asi que no deberia bucle [verificado en codigo: shim; inferido del crate getrandom 0.3.4 segun audit s2].
3. Contencion del servicio PS por una llamada por fotograma (la sonda de `real.rs:467` hace un IPC a Process9 cada tick) [verificado en codigo: tresigma/src/real.rs:467].
Mitigaciones baratas, independientes de la causa: (a) pedir siempre >=32 bytes y servir los bytes desde un buffer propio (envolver `RngCore` y pasarlo a libsignal, que ya recibe `rng` por parametro [verificado en codigo: tresigma-core/src/send.rs:135,148]); (b) sondear PS una vez por segundo, no por fotograma. Acceptance en R-5.

### 1.7 Malware en consola con CFW, volcados de Luma, residuos en memoria

- Cualquier homebrew corriendo en la misma consola lee toda la SD (FAT, sin permisos) [inferido; FAT no tiene permisos]. Con la passphrase fuerte solo ve ciegos; **un homebrew malicioso que sustituya el `.3dsx` (o un keylogger de touch) gana**: no hay defensa dentro del modelo [inferido]. Documentarlo como limite honesto.
- **Volcados de Luma**: Luma3DS captura excepciones ARM11 y svcBreak y ofrece guardar un volcado en `sdmc:/luma/dumps/arm11/` con registros y una vista parcial de pila [inferido; extracto de buscador no leido: https://github.com/LumaTeam/Luma3DS/wiki/Standard-features, https://www.github.com/LumaTeam/luma3ds_exception_dump_parser]. No he verificado el formato exacto (el parser en `exceptions/` es la referencia). Con `panic=abort` un fallo termina en `abort()`; si ese camino acaba en `svcBreak` o excepcion, hay volcado en la SD **sin cifrar** [inferido]. Riesgo: registros y pila pueden contener restos de claves temporales (pila de Argon2, bufer de passphrase en pila, claves AEAD derivadas en el marco) aunque `Zeroizing` limpie al salir de ambito. El heap (la clave de datos en `KeySlot`) no esta en la pila, pero un puntero a ella si [inferido].
  - Mitigacion: P1-4: `std::panic::set_hook` que haga `KeySlot::lock()` (necesita estar en un `static`/thread_local; hoy es `Rc<RefCell>` [verificado en codigo: tresigma-core/src/crypt.rs:17-24]) y borre pila de trabajo antes del abort; compilar con `-fstack-protector` el C propio; y documentar "si la app falla, borra `/luma/dumps/` antes de entregar la consola".
- Residuos en RAM: libsignal no pone a cero claves privadas (`IdentityKeyPair`/`PrivateKey` son `Copy`), sesiones, mensajes descifrados; solo se liberan al bloquear [verificado en codigo: docs/encrypted-storage.md "Secret hygiene"]. La memoria libre del homebrew puede persistir hasta el siguiente arranque; sin swap. Riesgo bajo-medio solo si el atacante tiene el aparato encendido/vivo.
- Autobloqueo: tras `lock.idle_minutes` (def. 15, acotado) y suspension APT; elimina clave, engine, sockets, miniaturas y copias de UI [verificado en codigo: docs/encrypted-storage.md "Lock model"]. **Sin verificar en hardware** (el hook APT no se pudo ejercitar en Azahar). Hay que probar: cerrar tapa, boton HOME, entrada en suspension por inactividad de la consola.

### 1.8 Canales laterales

- Temporizacion: ChaCha20-Poly1305 y Argon2 de RustCrypto; comparaciones de MAC en tiempo constante en provisioning [inferido; heredado del audit antiguo]. Una consola de un solo usuario sin red local hostil: bajo. Cache/EM/consumo: fuera de alcance.
- **Trafico**: tamanos de mensaje al servidor. El relleno de Signal (`pad`) se aplica [verificado en codigo: tresigma-core/src/send.rs:7 (`pad` importado de store)]. Los envios son *identified sender* (el servidor ve quien envia cada mensaje), a diferencia de Signal, que usa sealed sender por defecto con contactos con clave de perfil [verificado en codigo: tresigma-core/src/send.rs:1; Signal: inferido]. Impacto: metadatos de remitente visibles al servidor; el servidor ya autentica el dispositivo, asi que el delta es la ocultacion frente a un servidor comprometido. P2-4.
- Consultas de perfil: `GET /v1/profile/{aci}/{ver}` autenticado por websocket, un aci por contacto [verificado en codigo: tresigma-core/src/engine.rs:471]. Es el mismo patron que usan otros clientes para contactos, aunque Signal usa credencial de acceso no identificado cuando puede [inferido]. Informa al servidor de a que ACIs miras.
- Solicitud de sincronizacion de contactos cada 10 min hasta que el movil responda [verificado en codigo: commit abafb7e]: trafico a traves del movil, bajo riesgo; vigilar frecuencia (ver 3.5).

### 1.9 Privacidad de `diag.txt` (juicio)

Escribe `sdmc:/3ds/tresigma/diag.txt` **sin cifrar**, con `OpenOptions::append`, una linea cada vez que cambia el estado [verificado en codigo: tresigma/src/real.rs:222-226, 464-465]. La docstring de `Engine::diag` afirma "no keys, ids or message text" [verificado en codigo: tresigma-core/src/engine.rs:169]. **No es cierto en general**:
- Contiene `err`, `warn`, `last` y `probe`: cadenas de error. Para un mensaje que falla, `Undecryptable(e.to_string())` alimenta `last_ev` y de ahi `diag` [verificado en codigo: receive.rs:252, engine.rs:269-274, engine.rs:170]. El texto de libsignal para `UntrustedIdentity` es `"untrusted identity for address {0}"` y `SessionNotFound` imprime `"session with {address} not found"` cuando lleva direccion; la direccion es `<ACI>.<dispositivo>` (vease `addr_file`, store.rs:112) [verificado en fuente publica: https://raw.githubusercontent.com/signalapp/libsignal/v0.109.3/rust/protocol/src/error.rs; `UntrustedIdentity` imprime siempre la direccion y `SessionNotFound` solo si la tiene]. Por tanto **el ACI del contacto (y la fecha de modificacion) queda escrito en claro**. Tambien `warn = "<label>: <error>"` en envios [verificado en codigo: engine.rs:621].
- Los contadores `frames, text, call, other, prof` crecen con la actividad, y como se anade una linea en cada cambio, el fichero es un **registro de ritmo de actividad** (con mtime) [inferido de engine.rs:170 y real.rs:464-465]. Nunca se rota ni se acota: crece sin limite en FAT [verificado en codigo: real.rs:222-226].
- La redaccion `split("password=")` es cosmetica: la contrasena ya no va en la URL [verificado en codigo: real.rs:223].
- Es util para depurar, por eso existe (commits `e42f9c9`, `91e3741`...).
Conclusion: **valido solo como herramienta de desarrollo**. Para release: (a) apagado por defecto, activable por un fichero `settings` y avisando en pantalla; (b) escribir via `EncStorage` (cifrado con la clave de datos; solo cuando esta desbloqueada), (c) tope de tamano con rotacion (p. ej. 32 KiB, sobrescribir), (d) filtrar direcciones: sustituir cualquier cadena con forma de UUID por `<aci>`; (e) prueba automatica (R-2) que falle si diag contiene un patron UUID. Tambien: `settings` y `unlock_fails` no son secretos pero revelan que existe la app.

### 1.10 Politica de logs y panics

Release sin `println!`/archivos de log salvo `diag.txt` [verificado en codigo: audit s6, y la unica escritura nueva es `diag_log`]. `tls.c` solo guarda un string de error en memoria [verificado en codigo: tresigma/src/tls.c:30-33]. Los textos de error llegan a la UI. Con `panic=abort` no hay desenrollado; el mensaje de panic va a stderr (que en 3DS sin consola no se ve) [inferido]. Politica propuesta: ninguna cadena derivada de datos del par (ACIs, nombres, textos) puede llegar a un log; solo codigos y contadores; test de grep (R-2).

### 1.11 Entrega/recibos, "typing" y filtracion frente a Signal

- Recibos de entrega y de lectura: **activados por defecto**, configurables con `receipts.delivery` / `receipts.read` en `settings` (no hay interruptor en la UI que yo haya verificado) [verificado en codigo: tresigma-core/src/engine.rs:145]. Los recibos de lectura solo se envian para mensajes recientes y se agrupan [verificado en codigo: engine.rs:61,314-330]. Signal tiene por defecto recibos de lectura activados y los de entrega no son desactivables [inferido; contrastar en soporte de Signal].
- **Typing**: no se envian y los entrantes se ignoran (`"typing"` se devuelve como ignorado) [verificado en codigo: tresigma-core/src/receive.rs:225]. Es **menos filtracion que Signal por defecto**. No se envian "viewed", ni confirmaciones de lectura de notas de voz [inferido de ausencia de codigo: no verificado con grep especifico].
- No hay mensajes temporales (`expire`/`disappear` no aparece en el codigo [verificado en codigo: grep, core]): los mensajes con temporizador del par **no se respetan** y se guardaran para siempre en la SD, lo que contradice la expectativa de privacidad del remitente. P1-9: respetar `expireTimer` o al menos mostrar un aviso.
- Grupos: no soportados (la bandeja los ignora) [verificado en codigo: receive.rs:225 "unsupported content"]. Ojo: un mensaje de grupo se ve como "ignorado" y se acusa; el usuario pierde mensajes sin saberlo. P1-8.

### 1.12 Identidad y confianza (TOFU)

[verificado en codigo: tresigma-core/src/store.rs:130-143]: `is_trusted_identity` devuelve true si no hay identidad guardada o coincide. Cambio de clave -> false -> `UntrustedIdentity` -> **`Event::Undecryptable` y ack** [verificado en codigo: receive.rs:252], el mensaje se pierde y la direccion queda inenviable (envio da error). No hay numeros de seguridad, estado "verificado", ni aviso. libsignal ofrece `fingerprint` para derivar el codigo [verificado en codigo: ~/.cargo/git/checkouts/libsignal-2a193a9867decbc4/97801d2/rust/protocol/src/fingerprint.rs (checkout local mas nuevo que v0.109.3; existencia en el tag no comprobada)].

Riesgos TOFU: (1) un servidor malicioso puede presentar una clave falsa **en el primer contacto** sin que nadie lo detecte (limite inherente a TOFU; Signal tiene el mismo limite pero ofrece verificacion); (2) un cambio legitimo (reinstalacion del par) bloquea la conversacion sin explicacion: es un fallo de producto y de seguridad (pierde mensajes). Signal avisa con un mensaje de "numero de seguridad cambiado" y deja elegir. Se propone en R-3.

---------------------------------------------------------------------------------------------------

## 2. Brechas para un lanzamiento publico (P0/P1/P2)

Columna "Sin hardware": quien puede verificar sin consola ([C] agente/CI en host, [S] simulador Azahar, [H] solo hardware).

### P0: bloqueantes (no lanzar sin ellos)

| # | Brecha | Esfuerzo | Verifica | Notas |
|---|---|---|---|---|
| P0-1 | Nombre/icono: icono imita burbuja de Signal; descargo "no afiliado" | 1 d | [C] | Ver 3.3 |
| P0-2 | `diag.txt`: apagado por defecto, cifrado, rotado, sin ACIs | 1 d | [C][S] | 1.9 |
| P0-3 | Cambio de clave: estado de confianza por contacto, aviso, aceptar, numero de seguridad; no acusar y tirar | 4 d | [C] | 1.12; el mensaje queda "pendiente" hasta decidir |
| P0-4 | Cumplimiento AGPL: oferta de fuente en el `.3dsx` y en la UI ("Acerca de"), avisos de terceros completos, `vendor/` reproducible, aviso AGPL-3.0-only efectivo | 2 d | [C] | 3.2 |
| P0-5 | Cadena de suministro: ejecutar `cargo deny` y `cargo audit` (nunca corridos), hashes SHA-256 del release, firma (minisign/GPG) de `.3dsx` y fuente, SBOM CycloneDX | 2 d | [C] | 2.1 |
| P0-6 | Decision de TLS y compromiso de mantenimiento (wolfSSL recomendado, 1.4) y mensaje de reloj incorrecto legible | 1 d decidir + 6 d implementar | [C][S]; handshake real [H] | si no se hace, el producto morira cuando Signal retire el fallback RSA |

Nota: sin P0-6 puede haber una **beta** estrictamente etiquetada, pero no un producto "lanzado".

### P1: necesarios antes de decir "seguro"

| # | Brecha | Esfuerzo | Verifica |
|---|---|---|---|
| P1-1 | Medir Argon2id en Old y New 3DS reales; elevar a m=16-19 MiB si el heap lo permite (hoy 4 MiB); ayuda a elegir passphrase >=12 caracteres / medidor de entropia en la UI (minimo actual 8) | 1 d + hardware | [H] mide; [C] cambio |
| P1-2 | Fuzzing de todos los parsers (lista en 2.2) y 32 bits (`--target i686`) | 4 d | [C] |
| P1-3 | Auditoria de `unsafe`/FFI y comprobacion estatica de firmas (2.3) | 2 d | [C] |
| P1-4 | Higiene de claves: `panic_hook` que bloquea, estatica de `KeySlot`, borrado de pila, `mbedtls_platform_zeroize`, `Zeroizing<String>` en `TlsNet.path` | 2 d | [C][S] |
| P1-5 | Bloqueo de contactos/solicitudes de mensaje/limites de spam (hilos nuevos de desconocidos a "solicitudes", tope por hilo y global) | 4 d | [C] |
| P1-6 | Reloj: suelo compilado y aviso (1.5) | 1 d | [C] |
| P1-7 | Limites de reconexion/polling y de peticiones (no parecer abusivo ante Signal), registro propio de tasas | 1 d | [C] |
| P1-8 | No perder mensajes silenciosamente: grupos, tipos no soportados -> linea "mensaje no soportado" | 2 d | [C] |
| P1-9 | Respetar `expireTimer` (mensajes temporales) o avisar | 3 d | [C] |
| P1-10 | Politica de logs (1.10) y prueba automatica | 0.5 d | [C] |
| P1-11 | Idempotencia de recepcion: persistir plaintext antes del ack o avanzar sesion tras `append` (hoy el ratchet avanza antes de guardar: un fallo de escritura pierde el mensaje) | 2 d | [C] |
| P1-12 | Verificar autobloqueo (tapa, HOME, suspension) y volcado Luma en consola | 0.5 d | [H] |

### P2: mejoras

P2-1 recortar metadatos en nombres (nombrar ficheros por `HMAC(key, aci)` en vez de ACI; ocultar tamanos con relleno a bloques de 4 KiB) 3 d [C]; P2-2 un solo contenedor cifrado (un fichero) para ocultar el numero de contactos 5 d; P2-3 contador monotono / hash-chain de la raiz de estado para detectar rollback (ancla en `keys`, que esta fuera del AEAD; imposible detectar rollback total de la SD sin hardware seguro, solo parcial) 3 d; P2-4 sealed sender en salida (certificado de remitente + clave de acceso) 5 d, con cuidado: aumenta peticiones y tasas; P2-5 mezcla de entropia (1.6) 0.5 d; P2-6 rotacion de signed prekey y Kyber last-resort, reposicion periodica de prekeys 3 d; P2-7 proxy SOCKS/HTTP CONNECT 3 d; P2-8 `Authorization` ya hecho; P2-9 limpiar `.tmp` huerfanos en migracion 1 d.

### 2.1 Cadena de suministro: estado y plan

Verificado hoy:
- Dependencias git fijadas por `Cargo.lock` y comprobadas en `check-release.sh` (ctru-rs `6c51d775`, shim-3ds `98015084`, pthread-3ds `5d9e47ae`) [verificado en codigo: scripts/check-release.sh:15-30].
- libsignal `v0.109.3` fijado a `ed4fb2a9...` y arbol limpio por `fetch-vendor.sh` [verificado en codigo: scripts/fetch-vendor.sh:5-18]; `vendor/` esta en `.gitignore` [verificado en codigo: .gitignore]. En este worktree **no existe `vendor/`** (la compilacion no es posible sin ejecutar el script), por lo que no pude reconstruir el binario aqui. spqr por tag+lock [verificado en codigo: audit s8].
- `cargo deny` con politica de licencias compatibles con AGPL y orígenes permitidos [verificado en codigo: deny.toml:1-33]; el script los ejecuta solo si estan instalados y **ningun commit muestra una ejecucion** [inferido de `check-release.sh` linea de "skipped" y de ausencia de salida en el repositorio].
- Codigo C vendorizado: shine (commit `bc6e189`, ficheros presentes en el listado oficial de `toots/shine` en ese commit: `kernels_arm.c`, `psy.c`, `resample.c`... [verificado en fuente publica: https://github.com/toots/shine/tree/bc6e1899a170a0f6f37a61da19453e86aaa1ff73/src/lib]) y `jpeg-decoder` **parcheado en una sola linea**: el `diff` contra el crate 0.3.2 de crates.io solo cambia `src/worker/mod.rs:80` (`Multithreaded` -> `Immediate`, para no lanzar hilos) [verificado en codigo: tresigma-media/third_party/jpeg-decoder/src/worker/mod.rs:80, diff local]. Falta documentarlo en `THIRD_PARTY_NOTICES.md` y guardar el diff.
- Toolchain: devkitPro y portlibs binarios (mbedtls 2.28.8 en `/opt/devkitpro/portlibs/3ds`) quedan fuera del repo, sin hash [verificado en codigo: tresigma/build.rs vincula rutas absolutas; audit s8].

Plan (P0-5):
1. `cargo deny check` y `cargo audit` en cada `Cargo.lock` (tresigma, -core, -media, -dec, -mp3); guardar la salida en `docs/`; fallar el release si hay avisos sin justificar. Atencion a `yanked = "deny"` [verificado en codigo: deny.toml:1-33].
2. `scripts/vendor-sums.txt` con SHA-256 de `third_party/shine/*` y `jpeg-decoder/*` y de los tarballs de `symphonia*-0.6.1`; `check-release.sh` los verifica. Publicar `diff` del parche de jpeg-decoder contra el crate 0.3.2 de crates.io.
3. SBOM: `cargo cyclonedx` por crate + entradas manuales para mbedtls/wolfSSL, devkitARM/newlib, libctru, shine. Adjuntar al release.
4. Build reproducible: contenedor con devkitPro fijado por digest (`devkitpro/devkitarm@sha256:...`), `SOURCE_DATE_EPOCH`, `--locked`, rutas remapeadas (`--remap-path-prefix`), `CARGO_INCREMENTAL=0`. Acceptance: dos builds en maquinas distintas dan el mismo SHA-256 del `.3dsx` (los metadatos SMDH/icono incluidos). Es probable que haya diferencias (timestamps en el `.3dsx`/romfs); tratarlas una a una [inferido].
5. Publicacion: `.3dsx` + `SHA256SUMS` + firma (minisign) + tarball de fuente del mismo commit (incluye libsignal vendorizado o script con hash) en la misma pagina de release. La clave publica minisign va en el README.
6. **Sin canal de actualizacion automatico** (verificado: la app solo habla con hosts de Signal [verificado en codigo: grep de `*.signal.org` en tresigma/src y tresigma-core/src]). Mantenerlo asi: un actualizador in-app es una superficie de ataque enorme; el usuario compara el hash a mano.

### 2.2 Plan de fuzzing (cargo-fuzz, i686 y x86_64, con ASan)

**Implementado** en `fuzz/` (16 targets: wire, http_resp, attach, proto, content, frame, cipher, jpeg, png, webp, blurhash, audio, profile, records, crypt, contacts; `scripts/fuzz.sh`). Ejecucion de 100 s y de 240 s por target en x86_64 con ASan y `overflow-checks`: sin crash. i686 y las 1 h por target siguen pendientes. La tabla de abajo es el plan original.

Hoy solo existe `wire` [verificado en codigo: fuzz/fuzz_targets/wire.rs]. Targets a crear (cada uno con semillas de corpus de los tests existentes):

| Target | Entrada | Funcion | Invariante |
|---|---|---|---|
| `wire` (existe) | bytes | `parse_frame`, `Reasm`, `fields` | sin panic, longitudes acotadas |
| `http_resp` | bytes | `flow::parse_response` | sin panic, Content-Length/chunks acotados a 1 MiB |
| `envelope` | bytes | prost `WebSocketMessage`/`Envelope`/`Content` + `receive::parse` | sin panic |
| `attach_ptr` | bytes | `attach` (AttachmentPointer) | ruta/URL saneada (solo `[A-Za-z0-9_-]`), tope |
| `cipher` | bytes + clave fija | `tresigma_media::cipher` | no descifra sin HMAC valido; sin panic |
| `jpeg` | bytes | `decode` JPEG | memoria < tope; tiempo < 2 s host |
| `png` | bytes | `decode` PNG | idem |
| `audio` | bytes + hint | `tresigma_dec::Decoder` | tope de salida y errores |
| `profile` | bytes | descifrado nombre/avatar (`profile.rs`) | sin panic |
| `crypt_file` | bytes | `EncStorage::read` sobre fichero arbitrario | siempre `InvalidData`, jamas "ausente"; sin panic |
| `crypt_header` | bytes | `open_header` | sin panic; parametros fuera de rango rechazados |
| `msgdb` | bytes | `MessageDb::load` | sin panic (en 32 bits `13 + n` puede envolver: `store.rs:343-344` usa `u32 as usize`) [verificado en codigo: tresigma-core/src/store.rs:343-344] |
| `ws_handshake` | bytes | cabeceras HTTP del upgrade | sin panic |

Ademas: 32 bits (`cargo fuzz run --target i686-unknown-linux-gnu`), `-Z sanitizer=address`, y **`overflow-checks` en el perfil de fuzz** (el release las quita a proposito) [verificado en codigo: tresigma/Cargo.toml]. Cada panic de aritmetica es un hallazgo "lo que pasaria con overflow-checks" que debe resolverse con `checked_*` en nuestro codigo; en symphonia solo se reporta upstream. Objetivo de aceptacion: 1 h por target sin crash, corpus minimizado en el repo, y CI diario de 10 min.

`tresigma-mp3` (shine): fuzz de la funcion de codificacion con PCM aleatorio de longitudes arbitrarias bajo ASan/UBSan en host (no recibe datos del par, pero un fallo de memoria seria evitable) [verificado en codigo: tresigma-mp3/src/lib.rs].

### 2.3 Memoria, `unsafe` y FFI (el bug `i64` vs `long`)

`panic=abort`: un panic mata el proceso sin ejecutar destructores, por tanto **no se zeroizan** claves en un panic; mitigado por la clave de datos que vive en el heap y se pierde al terminar el proceso, no por borrado [inferido; ver P1-4]. Un `catch_unwind` ya no es posible con `abort`: la defensa es validar entradas, no capturar.

Superficie `unsafe` actual [verificado en codigo: grep `unsafe` en tresigma/src, tresigma-core/src (solo e2e.rs de tests), tresigma-media/src, tresigma-dec/src, tresigma-mp3/src]: `net.rs` (declaraciones `extern "C"` de `ts_*`/`tc_*` y llamadas), `main.rs` (`mallinfo`, `from_raw_parts` del framebuffer), `voice.rs` (microfono, `MICU_*`), `ui/mod.rs` (hook APT con `aptHook`, `from_raw_parts_mut` del framebuffer). `tls.c` es el unico C propio con datos de red.

El bug real hallado en hardware: `Rust i64` vs `C long` (un `long` de 32 bits en ARM, 64 en el `i64` de Rust: desplazamiento de la ABI) [verificado en codigo: commit `ee6f998`, mensaje]. Hoy `net.rs` usa `c_int`/`c_uint` de `std::ffi`, que se resuelven por el compilador y son seguros contra ese error [verificado en codigo: tresigma/src/net.rs:6-18]. El riesgo se repite cuando alguien escribe `i64` o `usize` para un `long`/`size_t`.

Comprobacion estatica propuesta (P1-3, ~1 d):
1. Regla `deny`: prohibir en bloques `extern "C"` los tipos `i64`, `u64`, `isize`, `usize`, `i32`, `u32` (obligar `core::ffi::c_*`). Implementacion: un test que lea los `.rs` de `tresigma*/src`, localice bloques `extern "C"` con una expresion regular y falle si aparece alguno; o `#![deny(improper_ctypes)]` (existe y es suficiente solo para tipos no FFI-safe, no para `i64`).
2. Contraste automatico con las cabeceras: generar con `bindgen` las declaraciones de `tls.c` (una cabecera `tls.h` nueva) en `build.rs` y usar las declaraciones generadas; el compilador impide las divergencias. Alternativa: `cbindgen`-inverso: compilar `tls.h` con `-Wconversion` y una pequena aplicacion C de prueba con `_Static_assert(sizeof(long)==sizeof(c_long))`.
3. Prueba de ABI en el arnes del simulador: una funcion C que devuelve `sizeof(long)`, `sizeof(size_t)`, `sizeof(int)` y `sizeof(void*)`; el test Rust compara con `size_of::<c_long>()`, etc. Es verificable en Azahar y host i686.
4. `#![forbid(unsafe_code)]` en `tresigma-core`, `-dec`, `-media` (salvo la parte SIMD de host de jpeg-decoder que no se compila en armv6k), para que el codigo critico de protocolo no pueda introducir `unsafe`. `tresigma-core` solo usa `unsafe` en tests de `e2e.rs` (contador de alloc): moverlo a `cfg(test)` con `#[allow]` local.

---------------------------------------------------------------------------------------------------

## 3. Legal y producto

No es asesoramiento legal; ver el punto "contratar revision" al final de cada subseccion.

### 3.1 Terminos de Signal y relacion con servidores

[verificado en fuente publica: https://signal.org/legal/] (extracto automatico; releer el texto vigente antes de publicar):
- Los Terminos **no mencionan explicitamente** clientes de terceros ni ingenieria inversa. Restringen crear cuentas "por medios no autorizados o automatizados" y recopilar informacion de usuarios "de manera no autorizada" (seccion "Harm to Signal"). La licencia es "limitada, revocable, no exclusiva e intransferible" para usar los Servicios, y Signal puede "modificar, suspender o terminar el acceso o uso... en cualquier momento por cualquier motivo".
- Marcas: "no puedes usar nuestros copyrights, marcas, dominios, logos, trade dress..." sin permiso escrito. La pagina de marcas anade que **el producto propio no puede usar la marca de Signal y debe quedar claro que lo opera otro, no Signal**; el logo no se altera [verificado en fuente publica: https://signal.org/brand, que dice "You may not use Signal's trademark in connection with your service", "DON'T describe your app or product as 'for Signal' when it is not integrated with the Signal platform", "DON'T use Signal or Signal Brand Assets in your domain name" y prohibe alterar el logo; https://signal.org/brand/trademarks/ solo trae atribucion y "la ausencia de un nombre en la lista no es renuncia"].
- Redaccion: no decir "para Signal"/"for Signal" en la descripcion; usar "cliente no oficial compatible con el servicio/protocolo".
- Aplicado a tresigma: **no crea cuentas** (se vincula como dispositivo secundario con QR desde el movil del usuario) y no recopila datos de usuarios; el punto debil es la clausula de terminacion discrecional. La cuenta es la del usuario; el riesgo es de bloqueo del dispositivo o de la cuenta, no se puede descartar [inferido].

Historial de postura de Signal:
- 2016, LibreSignal: Moxie Marlinspike escribio "I'm not OK with LibreSignal using our servers, and I'm not OK with LibreSignal using the name 'Signal'", dijo que el codigo es libre de usarse segun la licencia pero no su nombre ni el servicio, y agradecio cuando LibreSignal ofrecio cambiar nombre e icono [verificado en fuente publica: https://github.com/LibreSignal/LibreSignal/issues/37, 2016-05-05]. Tambien: "unlikely that we will ever federate with any servers outside of our control again".
- Desde entonces han existido clientes de terceros durante anos: signal-cli, Molly, Whisperfish, Flare, signald; **no he encontrado una politica oficial vigente de Signal sobre ellos ni informes verificados de bloqueos por usar un cliente no oficial** [inferido; resultados de busqueda de foros e issues de GitHub no leidos: solo hablan de limites de registro (429), captchas y "proof required"; ninguno prueba un baneo por cliente]. En 2025, tras el caso TeleMessage, la Signal Foundation dijo que no puede garantizar las funciones de seguridad de versiones no oficiales [inferido; extracto de buscador no leido: https://heise.de/-10373325].
- Conclusion honesta: **tolerado de hecho, no autorizado de derecho**. Signal podria bloquear clientes no oficiales (por ejemplo con atestacion de aplicacion; hay articulos comerciales que lo predicen [inferido; opinion de un proveedor comercial, no leida: https://approov.io/blog/the-signal-clone-crisis-why-app-attestation-is-no-longer-optional]) sin aviso.

Riesgo de baneo de cuenta para el usuario: evidencia de que ocurra por usar un dispositivo vinculado no oficial: **ninguna encontrada** [inferido; ver 3.1, solo busquedas de foros]. Factores propios que podrian parecer anomalos [inferido]: subida de 20 prekeys EC + 20 Kyber, sondas `GET /v1/devices` y `/v2/keys` en cada conexion [verificado en codigo: tresigma-core/src/engine.rs:606-607], peticion de contactos cada 10 min, descarga de perfiles de todos los contactos. Mitigaciones: sonda de diagnostico off en release, backoff, y un User-Agent honesto (`tresigma/0.1`, ya presente [verificado en codigo: tresigma/src/net.rs:68]; no suplantar Signal-Android). Informar al usuario: "puede dejar de funcionar y Signal podria suspender el dispositivo vinculado; tu cuenta principal esta en tu movil".

Recomendacion: escribir a Signal (security/legal) **antes del lanzamiento** describiendo el proyecto; es barato y la unica forma de convertir "tolerado" en algo mejor. No lo hice (sin comunicacion externa).

### 3.2 Licencias y lista de cumplimiento AGPL para distribuir el `.3dsx`

- libsignal es AGPL-3.0-only [verificado en codigo: ~/.cargo/git/checkouts/libsignal-2a193a9867decbc4/97801d2/rust/net/src/certs.rs:3 (cabecera SPDX); en este worktree `vendor/` no esta]. El binario que enlaza libsignal es una obra combinada: **efectivamente AGPL-3.0 (solo)**, aunque el codigo propio sea `or-later` [inferido]: declararlo asi en `README`/aviso, para no inducir a error.
- Signal-Android, Signal-Desktop y Signal-iOS: AGPL-3.0 [verificado en fuente publica: https://raw.githubusercontent.com/signalapp/Signal-Android/main/LICENSE (AGPL v3, 19-nov-2007)]. Molly (fork de Signal-Android) lo cumple publicando su fuente, y dice abiertamente que conecta a los servidores de Signal [inferido; extracto de buscador no leido: https://github.com/mollyim/mollyim-android]. Los forks que usan los servidores siguen el patron: fuente publica + nombre distinto + descargo.
- Lista de verificacion (todo [C]):
  1. Fuente correspondiente completa del `.3dsx` publicado: tarball del commit exacto + `vendor/libsignal` en el mismo commit (o el script con el hash) + scripts de build + `Cargo.lock`. AGPL s6: acompana al binario o oferta escrita de 3 anos [inferido de la redaccion de la licencia; releer].
  2. Aviso en la app (Acerca de): nombre, "AGPL-3.0", URL de la fuente, "sin garantia" (s5/s7 de AGPL: "Appropriate Legal Notices") [inferido]. Hoy no hay pantalla con licencia: busqueda de `AGPL|licen|source` en `ui/mod.rs` sin resultados [verificado en codigo: grep].
  3. `LICENSE` + `THIRD_PARTY_NOTICES.md` dentro del release. Completar las filas "por verificar" de `THIRD_PARTY_NOTICES.md`: jpeg-decoder (MIT OR Apache-2.0, **y** el parche), libopus (solo si se distribuye `tresigma-audio`; **no entra en el `.3dsx` de la app** [verificado en codigo: tresigma/Cargo.toml]), mbedtls (elegir y declarar la rama **Apache-2.0**), ctru-rs/libctru (zlib/MIT [inferido]), `png`, `qrcode`, RustCrypto, `prost`. Automatizar con `cargo about`/`cargo deny list`.
  4. **symphonia (MPL-2.0)**: conservar cabeceras de copyright, indicar donde esta la fuente de esos ficheros (tag `v0.6.1` + tarballs de crates.io) y que no se modificaron [verificado en codigo: THIRD_PARTY_NOTICES.md, seccion "symphonia"]. Ya cumplido en texto; falta incluirlo en el release.
  5. **shine (LGPL-2.0-or-later)**: se enlaza estaticamente; se usa bajo la opcion "o posterior" combinada con AGPL-3.0 [verificado en codigo: THIRD_PARTY_NOTICES.md fila shine]. Para el LGPL con enlace estatico hay que permitir **volver a enlazar**: la fuente completa del proyecto ya cubre esto, pero mencionar en el aviso que el usuario puede reemplazar shine y reconstruir [inferido].
  6. **mbedtls**: Apache-2.0 o GPL-2.0-or-later; elegir Apache-2.0 y conservar el aviso `NOTICE` [verificado en codigo: THIRD_PARTY_NOTICES.md]. **wolfSSL** (si se adopta): GPLv3 o licencia comercial [verificado en fuente publica: wolfSSL LICENSING]; con AGPL-3.0 es compatible via s13 de GPLv3 [inferido]; documentar.
  7. libctru/devkitARM/newlib: runtime y bibliotecas con excepciones para enlazar; mencionar [inferido].
  8. Fuente de la **iconografia, fuentes y assets** (tabla de fuentes `font_data.rs`, `logo18.rgb`, fotos de pruebas `sim_*.jpg`, `assets/*.enc`): comprobar origen y licencia; las fotos y audios de ejemplo no deben tener personas ni voces reales sin permiso. [inferido: no verificado el origen]
  9. AGPL s13 (uso por red) afecta a servidores propios; tresigma es cliente, **no es aplicable** salvo que se ofrezca un servicio [inferido].
- Revision legal recomendada para: combinacion AGPL-3.0-only/or-later, LGPL estatico en consola, MPL-2.0.

### 3.3 Nombre y logo

- Nombre actual `tresigma` ("3sigma" en el DRBG): no contiene "Signal" literal [verificado en codigo: tresigma/Cargo.toml], pero se escribe y suena cerca de "sigma/signal" y el icono es "Signal-style" [verificado en codigo: commit `ed71a69` "Signal-style icon with sigma"]. Las directrices de Signal prohiben usar su marca "en relacion con tu servicio" y exigen que quede claro quien opera el producto [verificado en fuente publica: https://signal.org/brand]. Moxie acepto el cambio de nombre e icono de LibreSignal [verificado en fuente publica: issue 37].
- **Decision**: (a) mantener `tresigma` solo si se confirma ausencia de conflicto (buscar marcas registradas en EUIPO/USPTO, y clases 9/42) [inferido]; (b) **sustituir el icono** por uno sin burbuja de dialogo con cola y sin el azul de Signal (#3A76F0 aprox.) [inferido]. Concepto sugerido: silueta de consola cerrada (bisagra) con una sigma mayuscula Σ y un "3", en la paleta Catppuccin que ya usa la UI [verificado en codigo: commit `151f3b1` paleta Mocha]; formas: cuadrado redondeado, no circulo; (c) descripcion: "Cliente no oficial para dispositivos vinculados, compatible con el protocolo de Signal. No esta afiliado a ni respaldado por Signal Messenger / Signal Foundation." Mencion "Signal" solo de forma nominativa y descriptiva, nunca en nombre, icono, banner ni dominio; (d) no usar `signal.org`, ni el nombre del dispositivo vinculado `Signal ...`; el nombre de dispositivo vinculado que ve el movil no se localizo en `real.rs` (el unico "3DS" visible esta en un test, tresigma-core/src/link.rs:129); [inferido] confirmar en pantalla que no contenga "Signal".
- Capturas y documentacion: no incluir logos de Signal. Revisar `docs/screens/` y `tresigma/azahar_qr.png` (el audit pide comprobar que no contengan un QR vivo) [verificado en codigo: docs/security-audit.md s6].

### 3.4 Politica de privacidad, exportacion, ToS propios

- Politica de privacidad (UE/RGPD y EEUU): [inferido; no es asesoria]
  - Qué se trata: solo en la SD del usuario; sin servidores propios ni telemetria [verificado en codigo: grep de hosts: solo `chat.signal.org`, `cdn.signal.org` y `cdn2.signal.org`; ningun otro host aparece en el codigo de red].
  - Datos que se ven en claro en la SD: nombres de fichero (ACIs), tamanos, fechas, `settings`, y `diag.txt` si no se corrige (1.9).
  - A quien se envian datos: a Signal (mensajes cifrados, consultas de perfil, descarga de adjuntos desde CDN con IP).
  - Responsable: el desarrollador no recibe datos; la politica debe decirlo y listar que el usuario controla todo.
  - Contacto, versionado, y un parrafo de limitaciones: borrado seguro, SD perdida, passphrase.
- Terminos propios (licencia): AGPL; sin garantia; "no afiliado".
- Control de exportacion de cripto: el software implementa cripto estandar (AES, ChaCha20, Argon2, X25519, TLS, Kyber). [inferido, no asesoria] En EEUU, el codigo fuente de cifrado **publicamente disponible** queda fuera de la EAR salvo cifrado "no estandar", y la notificacion por correo a BIS/ENC era el procedimiento clasico; la regla de 2021 la simplifico. **No pude verificar el texto vigente**: la pagina de 15 CFR 740.13 devuelve el apartado (e) como "[Reserved]" [verificado en fuente publica: https://www.law.cornell.edu/cfr/text/15/740.13]; hay que leer 15 CFR 734.7 y 742.15(b) y la Nota 4 de la Categoria 5 Parte 2. En la UE, el Reglamento 2021/821 excluye software "de dominio publico"; el desarrollador en Espana debe confirmar con la autoridad (SGCEX) [inferido]. Accion: 0.5 d de investigacion + una consulta legal corta antes de publicar binarios.

### 3.5 Riesgos no tecnicos (resumen)

1. Bloqueo por Signal sin aviso (3.1). 2. Reclamacion de marca por icono/nombre (3.3), reducible con P0-1. 3. Cumplimiento AGPL (3.2): incumplir es el riesgo de mayor probabilidad si se publica un `.3dsx` sin fuente. 4. Expectativas de seguridad: la gente asumira "Signal = seguro"; hay que declarar los limites (consola sin ASLR, SD en claro en metadatos, no hay grupos ni temporales, sin verificacion de seguridad). 5. Soporte y responsabilidad: no prometer un canal de actualizaciones; sin vulnerabilidad coordinada hay que publicar un `SECURITY.md` con contacto y plazo. 6. Menores y entornos de riesgo (periodistas/activistas): **no recomendar** el uso donde un fallo cueste dano fisico. 7. Cuenta y numero de telefono del usuario: sensibles; no registrar ni solicitar.

---------------------------------------------------------------------------------------------------

## 4. Hoja de ruta ordenada por dependencias (ejecutable sin hardware)

Notacion: R-n = elemento; "Dep" = prerrequisitos; "Aceptacion" = prueba automatizable salvo que se indique `[H]`.

| R | Elemento | Dep | Aceptacion |
|---|---|---|---|
| R-1 | Icono y descargos (P0-1): nuevo icono, `README`/aviso "no afiliado", `about` en la UI | - | captura de pantalla de la UI y revision visual; `grep -ri "signal" tresigma/Cargo.toml tresigma/icon*` no encuentra marca; icono distinto en forma y color [revision humana] |
| R-2 | `diag.txt` seguro (P0-2, P1-10) + politica de logs | - | test: ejecutar el simulador con un par que produzca `UntrustedIdentity`; `diag.txt` no contiene ningun patron `[0-9a-f]{8}-[0-9a-f]{4}-...` ni 'aci'; tamano <= tope tras 10000 eventos; con `diag` apagado no se crea el fichero |
| R-3 | Confianza de identidad (P0-3) | R-2 | tests host: (a) mensaje con clave nueva queda `pending`, no se acusa; (b) enviar a una clave cambiada da error "clave cambiada" y no pierde el texto; (c) aceptar la clave nueva guarda `rid/` y entrega los pendientes; (d) numero de seguridad de 60 digitos identico en dos pares (test cruzado con libsignal `fingerprint`); (e) marca de verificado persiste cifrada |
| R-4 | TLS: wolfSSL (P0-6) | decision | host/simulador: compilar con wolfSSL para armv6k; en Azahar, `GET /v1/config` -> 404 y upgrade WebSocket -> 101 (el reporte de fase 0 es la referencia [verificado en codigo: PLAN.md:54]); pruebas negativas: CA equivocada falla, hostname equivocado falla, reloj en 2000 falla con mensaje legible; `[H]` handshake real en Old y New 3DS; mantener fijadas ambas raices (RSA 2032 y Ed25519 2036) |
| R-5 | RNG (1.6) | - | arnes Azahar: llamadas con n = 1..64 sin cuelgue (deadline 1 s por llamada); test host del envoltorio con un `RngCore` falso que devuelve trozos de 1 byte; el contador de IPC baja a <= 1/s; `[H]` el mismo arnes en consola real |
| R-6 | Higiene de claves (P1-4) | - | test: tras `lock()`, escanear heap simulado (en host con `MemStorage`) y no encontrar la clave de datos (usar un `GlobalAlloc` que registra y borra); panic hook ejecuta el bloqueo (test con `std::panic::catch_unwind` en host con `panic=unwind`) |
| R-7 | FFI estatico (P1-3) | - | test `ffi_signatures`: falla si `extern "C"` contiene `i64/u64/usize/isize`; prueba de tamanos C/Rust en Azahar y en i686 |
| R-8 | Fuzzing (P1-2) | R-6 no necesario | 13 targets de 2.2; 1 h sin crash por target; `cargo fuzz` en CI (10 min) |
| R-9 | Supply chain (P0-5) | - | `scripts/check-release.sh` ejecuta deny+audit **obligatorios**; `SHA256SUMS`, firma y SBOM generados por `scripts/release.sh`; build reproducible en dos maquinas (mismo hash) |
| R-10 | AGPL y avisos (P0-4) | R-9 | `scripts/make-source-tarball.sh` produce el tarball de fuente del commit; la UI muestra "Acerca de" con URL y licencia; `THIRD_PARTY_NOTICES.md` sin filas "por verificar" (test: `grep -c "por verificar"` == 0) |
| R-11 | Argon2 (P1-1) | `[H]` | medicion en Old/New 3DS; si t_unlock > 4 s bajar parametros; si < 1.5 s subir `m_kib`; `change_passphrase` con UI (hoy sin UI) [verificado en codigo: docs/encrypted-storage.md]; medidor de passphrase con minimo de 12 caracteres para nuevas configuraciones; test host: cabeceras antiguas siguen abriendo |
| R-12 | Reloj (P1-6) | R-4 | test host de `clock_floor`; simulador con reloj en 1970 muestra el aviso, no llama a TLS |
| R-13 | Bloqueo y solicitudes (P1-5) | R-3 | tests: contacto bloqueado no crea hilo ni acusa recibo; desconocido va a "solicitudes"; tope global de hilos |
| R-14 | No perder mensajes (P1-8, P1-11) | R-3 | test: un mensaje de grupo muestra "no soportado"; fallo de `append` simulado -> redelivery sigue funcionando (sesion no avanzo) |
| R-15 | Temporales (P1-9) | R-14 | test: mensaje con `expireTimer` desaparece de `msg/` al expirar; con reloj incorrecto no se borra antes de tiempo |
| R-16 | Metadatos (P2-1/2) | R-3 | test: el listado de `msg/` no contiene ACIs; migracion de datos antiguos |
| R-17 | Rollback (P2-3) | R-16 | test: restaurar un `ses/` viejo se detecta o se declara explicito como no cubierto en la UI |
| R-18 | Release gate final | todo | lista de comprobacion en 5 |

Orden minimo sugerido para una beta: R-1, R-2, R-9, R-10, R-3, R-6, R-7. Despues R-5, R-4 (el de mayor esfuerzo), R-11 (necesita consola).

---------------------------------------------------------------------------------------------------

## 5. Lista final de release ("puerta")

- [ ] Todo P0 cerrado y R-1..R-4, R-9, R-10 aceptados.
- [ ] `cargo deny` y `cargo audit` limpios (o excepciones razonadas).
- [ ] Fuzz 1 h por target sin crash.
- [ ] Medicion en hardware: Argon2, autobloqueo, handshake TLS, RNG.
- [ ] Hash firmado, SBOM, tarball de fuente.
- [ ] Textos legales y de privacidad; SECURITY.md con contacto.
- [ ] Mensaje al usuario: no oficial; puede dejar de funcionar; sin grupos; no usar donde la vida dependa.
- [ ] Consulta legal breve (marca, AGPL/LGPL, exportacion).

## 6. Lo que no pude verificar

Nada se ejecuto (ni hardware, ni Azahar, ni `cargo audit`/`cargo deny`: no estan instalados en esta maquina). Los Terminos de Signal se leyeron solo como extracto automatico de la pagina; la pagina de marcas `signal.org/brand/trademarks/` solo trae atribucion y las reglas utiles estan en `signal.org/brand`. Varias fuentes de 3.1 y 1.7 son extractos de buscador no leidos (marcados `[inferido]`). No pude reproducir el cuelgue de `getrandom` de 1 byte (1.6). No medi Argon2 en consola. No verifique el formato de los volcados de Luma ni si `abort()` llega a svcBreak. No pude reconstruir el binario (`vendor/` ausente en este worktree). No lei el texto completo y vigente de los Terminos de Signal, solo un extracto automatico de la pagina. No confirme las fechas de soporte de mbedtls 4.x ni la licencia exacta de wolfSSL. Las lineas citadas de `store.rs` (p. ej. 206-218) vienen del audit antiguo y pueden haber cambiado. El texto de 15 CFR 740.13(e) no estaba disponible. Ninguna afirmacion sobre bloqueos de cuentas por clientes no oficiales esta respaldada por evidencia primaria; la ausencia de evidencia no es garantia.
