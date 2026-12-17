# tresigma — cliente Signal para Nintendo 3DS

## Realidad del port
No es un fork tipo Molly: Molly es Signal-Android (Kotlin/JVM). La 3DS (ARM11, ~64 MB usables en homebrew, sin JVM) no puede ejecutarlo.
tresigma es un cliente **nativo nuevo**, modo **dispositivo vinculado** (como Signal Desktop): la 3DS muestra un QR y se enlaza al móvil.
Registrar cuenta nueva (SMS + captcha) queda fuera de alcance.

## Referencias (en vez de Signal-Android)
libsignal (Rust), libsignal-service-rs, presage, gurk-rs, signal-cli.

## Stack propuesto (a verificar en Fase 0)
Rust + rust3ds/ctru-rs, target `armv6k-nintendo-3ds` (nightly, build-std), TLS con mbedtls (el SSL de la 3DS es demasiado viejo), libsignal-protocol por PQXDH.

## Fase 0 — go/no-go (sin UI hasta pasarla)
- a) hello-world `.3dsx` en Azahar
- b) TLS 1.2+ a los servidores de Signal desde Azahar (y hardware real)
- c) compilar crate libsignal-protocol para 3DS + autotest de generación de claves
- d) medir RAM. Revisar dependencias: BoringSSL, ring, tokio/mio (sin epoll en 3DS).
Si b o c fallan: parar y reportar.

## Fase 1 — vinculación: QR, provisioning WebSocket, claves
## Fase 2 — recibir/enviar texto, almacenamiento en SD
## Fase 3 — UI (pantalla táctil, teclado), contactos/grupos
## Fase 4 (ver abajo: adjuntos e imagenes), Fase 5 audio, Fase 6 llamadas; pulido y hardware real al final

## Fase 4 — adjuntos e imagenes (ampliada)
- Descarga: GET /v2/attachments/form o ruta CDN (cdn.signal.org usa RSA: mbedtls ya verificado en Fase 0). Descifrado AES-256-CBC + HMAC-SHA256 con la clave del AttachmentPointer; comprobar digest.
- Render: decodificar JPEG/PNG/WebP con una libreria portable (stb_image / libjpeg-turbo / png) escalando a la marcha (descarte por bloques DCT) para no pasar de ~2-3 MB de RAM por imagen; limite de tamano de descarga (p.ej. 2 MB) y de resolucion (p.ej. 4000x4000 -> escalar 1/8). Mostrar en la pantalla superior (400x240) y miniaturas en el chat. GIF/stickers: primer fotograma.
- Envio de imagenes: fuera de alcance inicial (la camara 3DS es de 0,3 MP): primero solo recibir/ver.
- Puerta go/no-go: render de una imagen cifrada de prueba en Azahar y medir RAM/tiempo.

## Fase 5 — notas de voz y audio (investigado, ver tresigma-audio/)
- Formato real en el cable (fuentes: Signal-Android, Signal-iOS, Signal-Desktop): Android AAC-LC en ADTS crudo 44,1 kHz mono 32 kbps; iOS .m4a (AAC-LC en MP4); Desktop MP3 (lame). NINGUN cliente oficial envia Opus. Decodificadores necesarios: AAC-LC (ADTS + demuxer M4A) y MP3. El content-type exacto de Desktop (audio/mpeg vs audio/mp3) sin confirmar. Campos AttachmentPointer: flags VOICE_MESSAGE=1, audioWaveform=21, audioDurationSeconds=22 (leidos con un resumen, verificar numeros antes de codificar).
- Hecho: reproduccion por ndsp de AAC-LC ADTS/M4A, MP3 y Opus en Azahar (inicialmente faad2/minimp3 vendorizados, sustituidos despues por symphonia 0.6.1 puro Rust, MPL-2.0; libopus 1.5.2 punto fijo). Coste en el emulador: ~33-40 ms por segundo de audio (3-4% de un nucleo); estimacion ARM11 SIN MEDIR: 5-12%.
- Grabacion: API del micro por ctru-sys (16360 Hz); el plumbing funciona en Azahar pero su micro esta mudo: contenido de audio SOLO verificable en hardware. Opus encode: complejidad 0 ~15-30% de un nucleo (estimado), complejidad 5 ~40-75%.
- Envio: MP3 (encoder ligero tipo shine) o AAC; Opus solo si se verifica interop con Android/iOS.
- Nota de licencia: symphonia es MPL-2.0 (copyleft por fichero), compatible con AGPL; ver THIRD_PARTY_NOTICES.md.
- Azahar necesita un dspfirm.cdc de relleno en sdmc/3ds/ para iniciar ndsp (no esta en git).
- Pendiente solo en hardware real: audio audible, latencia/underruns de ndsp, coste real en ARM11, calidad del micro.

## Fase 6 — llamadas (estudio hecho: docs/calls-feasibility.md, tresigma-calls/)
- Medicion: en Azahar los tiempos son ciclos de guest (~1 tick/instruccion, sin modelo de cache): cota inferior CPI=1 para la ARM11, no tiempo de host. Real: ~1.1-2x peor (SIN MEDIR).
- Veredicto: GO-con-limites para voz 1:1, condicionado a una prueba en hardware real. Old 3DS solo con perfil de envio degradado (Opus 16 kHz, complejidad 0-1, paquetes de 20 ms, ICE solo-relay): 27% de un nucleo a CPI=1, estimado 30-54% real. El perfil por defecto de Signal (48 kHz, c9, 60 ms) es NO-GO en Old 3DS. New 3DS: holgado (estimado 14-26%).
- Bloqueos: (1) RingRTC no es portable (envuelve libwebrtc C++ de Signal): habria que escribir STUN/TURN/ICE, SRTP y RTP-data desde cero; (2) medios con AES-256-GCM (clave por X25519+HKDF, NO DTLS-SRTP) y control por RTP PT 101; (3) WiFi 802.11b/g con jitter sin medir; (4) un solo nucleo en Old 3DS; (5) los parametros SDP estan fuera del repo RingRTC: hace falta capturar una llamada real.
- Fallback viable ya: mostrar llamada entrante desde el Offer, responder Hangup/Busy y guardar historial desde sync messages, sin audio.
- Fallback sin audio IMPLEMENTADO (rama feat/calls-fallback): Offer -> toast en pantalla superior + Hangup(NORMAL) al llamante (lo que envia un callee RingRTC; ajuste `calls.auto_decline` en `settings`, por defecto true), historial (rechazada/perdida/atendida en otro dispositivo/saliente) desde Hangup y sync CallEvent. Capturas en docs/screens/calls/fallback_*.png. Sin probar contra el servidor real.
- Siguiente en esta linea solo tras una medicion en hardware real.

## Orden y dependencias
Fase 1 (enlace real) -> Fase 2 verificada contra servidor -> Fase 4 imagenes -> Fase 5 audio -> Fase 6 solo si el benchmark pasa. Todo lo que dependa del servidor real requiere la prueba con una cuenta (escaneo del QR por el usuario).

## Resultados Fase 0 (2026-12-17)
- 0a OK: hello-world corre en Azahar (phase0/hello).
- 0b GO (resuelto): mbedtls 2.28 + TLS1.2 funciona contra chat/storage/cdn.signal.org en Azahar, verificando la CA privada de Signal. Clave: ofrecer SOLO suites ECDHE-RSA (mbedtls_ssl_conf_ciphersuites); si se ofrece alguna suite ECDSA, chat.signal.org sirve su cert Ed25519 y falla (-0x3C80 / alert 80). Verificado con openssl y en Azahar (phase0/tls, sdmc tls_log.txt: HTTP 404 desde chat.signal.org). ~45KB heap/sesion. wolfSSL descartado como principal, pero queda como plan B VERIFICADO: wolfSSL 5.9.4 (phase0/wolfssl, necesita WOLFSSL_SP_4096) verifica el cert Ed25519 directo, negocia TLS 1.3 con chacha20-poly1305, GET /v1/config=404 y el upgrade WebSocket a /v1/websocket/ devuelve 101; 587KB, ~3KB heap extra por sesion.
- 0c GO: libsignal v0.109.3 (libsignal-protocol, PQXDH/Kyber1024) compila sin parches para armv6k-nintendo-3ds, todo Rust puro, self-test PASS en Azahar (reproducido). 3dsx 1.6MB. PQXDH 69ms en Azahar = ciclos de guest (~18M ciclos a 268MHz, CPI=1), NO tiempo de host: en ARM11 real probablemente 1.1-2x mas (sin medir). Corrige la estimacion previa de 20-50x.
- Protocolo de vinculacion: docs/linking-protocol.md. Hallazgos: el servidor migra prekeys/envio a gRPC (HTTP/2) segun libsignal-service-rs e71e575 (sin confirmar en produccion: PROBAR primero); sesiones nuevas exigen SPQR; WebSocket HTTP/1.1 a provisioning devuelve 101.
- 0d pendiente: RAM real y rendimiento en hardware 3DS.

## Estado
- Azahar 2127.1.1 AppImage en ~/.local/bin/azahar.AppImage
- devkitPro, Rust nightly, cargo-3ds instalados
- Salida virtual Hyprland HEADLESS-1 (temporal)
- Siguiente: Fase 1: WebSocket sobre mbedtls (provisioning), QR, ProvisionMessage; comprobar si REST sigue vivo vs gRPC
- Fase 1c (2026-12-17): flujo completo cableado (tresigma-core/src/flow.rs + tresigma/src/main.rs). Probado solo contra stub local (feature sim-primary, Azahar: Linked + sim_account.json). PUT /v1/devices/link real NO probado contra el servidor (requiere escaneo real).
- Unificacion (2026-12-17): una sola app. `tresigma-core/src/engine.rs` (recibir, enviar, prekeys en lotes de 20, keepalive, reconexion; REST sobre el mismo websocket autenticado) + `tresigma/src/real.rs` (`RealBackend`: vinculacion con QR renovable -> lista/chat) + `net.rs` (shim TLS, WebSocket). Un solo hilo, un paso bloqueante por frame (conectar TLS, enviar). Build `--features sim-primary`: fakes en proceso (`sim_net.rs`) y sesion guiada; capturas en docs/screens/unified_*.png. Sin probar contra el servidor autenticado real.
