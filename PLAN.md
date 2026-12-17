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

## Fase 5 — notas de voz y audio
- Formato de notas de voz de Signal: AAC (m4a) en Android/iOS, y Opus en clientes de escritorio; comprobar cual llega y por plataforma.
- Reproduccion: ndsp (DSP de la 3DS) con PCM 16 bit. Decodificar Opus con libopus (C, portlib o cross-compile; ARM11 a 268 MHz deberia manejar voz a 16-24 kbps; medir). AAC: evaluar fdk-aac/faad2 (mas pesado; medir) o pedir solo Opus.
- Grabacion: micro de la 3DS via libctru mic service (PCM 16 kHz), codificar Opus, cifrar y subir como adjunto con flag VOICE_MESSAGE.
- Puerta go/no-go: decodificar y reproducir una nota Opus y otra AAC en Azahar (si el emulador emula DSP/mic) y en hardware real.

## Fase 6 — llamadas (investigacion, NO compromiso)
- Signal usa RingRTC (Rust, WebRTC propio): ICE/STUN/TURN, DTLS-SRTP, Opus, senalizacion por mensajes de llamada (CallMessage), llamadas de grupo con SFU. En una ARM11 de 268 MHz y ~64 MB utiles es muy probable que NO sea viable en tiempo real (criptografia SRTP + Opus + jitter buffer + ICE + red WiFi 802.11g de la 3DS).
- Plan: (1) estudio de viabilidad medido: CPU de Opus encode/decode + SRTP AES-GCM + ICE minimo; (2) si es viable, solo llamadas de voz 1:1 sin video; (3) alternativa realista: rechazar/indicar "llamada entrante" y mostrar historial de llamadas via sync messages, sin audio.
- Puerta go/no-go antes de escribir codigo de llamadas: benchmark de Opus+SRTP en hardware real. Video y llamadas de grupo: descartados.

## Orden y dependencias
Fase 1 (enlace real) -> Fase 2 verificada contra servidor -> Fase 4 imagenes -> Fase 5 audio -> Fase 6 solo si el benchmark pasa. Todo lo que dependa del servidor real requiere la prueba con una cuenta (escaneo del QR por el usuario).

## Resultados Fase 0 (2026-12-17)
- 0a OK: hello-world corre en Azahar (phase0/hello).
- 0b GO (resuelto): mbedtls 2.28 + TLS1.2 funciona contra chat/storage/cdn.signal.org en Azahar, verificando la CA privada de Signal. Clave: ofrecer SOLO suites ECDHE-RSA (mbedtls_ssl_conf_ciphersuites); si se ofrece alguna suite ECDSA, chat.signal.org sirve su cert Ed25519 y falla (-0x3C80 / alert 80). Verificado con openssl y en Azahar (phase0/tls, sdmc tls_log.txt: HTTP 404 desde chat.signal.org). ~45KB heap/sesion. wolfSSL descartado como principal, pero queda como plan B VERIFICADO: wolfSSL 5.9.4 (phase0/wolfssl, necesita WOLFSSL_SP_4096) verifica el cert Ed25519 directo, negocia TLS 1.3 con chacha20-poly1305, GET /v1/config=404 y el upgrade WebSocket a /v1/websocket/ devuelve 101; 587KB, ~3KB heap extra por sesion.
- 0c GO: libsignal v0.109.3 (libsignal-protocol, PQXDH/Kyber1024) compila sin parches para armv6k-nintendo-3ds, todo Rust puro, self-test PASS en Azahar (reproducido). 3dsx 1.6MB. Tiempos del emulador (host): PQXDH 69ms. En ARM11 real sera 20-50x mas lento (sin medir).
- Protocolo de vinculacion: docs/linking-protocol.md. Hallazgos: el servidor migra prekeys/envio a gRPC (HTTP/2) segun libsignal-service-rs e71e575 (sin confirmar en produccion: PROBAR primero); sesiones nuevas exigen SPQR; WebSocket HTTP/1.1 a provisioning devuelve 101.
- 0d pendiente: RAM real y rendimiento en hardware 3DS.

## Estado
- Azahar 2127.1.1 AppImage en ~/.local/bin/azahar.AppImage
- devkitPro, Rust nightly, cargo-3ds instalados
- Salida virtual Hyprland HEADLESS-1 (temporal)
- Siguiente: Fase 1: WebSocket sobre mbedtls (provisioning), QR, ProvisionMessage; comprobar si REST sigue vivo vs gRPC
- Fase 1c (2026-12-17): flujo completo cableado (tresigma-core/src/flow.rs + tresigma/src/main.rs). Probado solo contra stub local (feature sim-primary, Azahar: Linked + sim_account.json). PUT /v1/devices/link real NO probado contra el servidor (requiere escaneo real).
- Unificacion (2026-12-17): una sola app. `tresigma-core/src/engine.rs` (recibir, enviar, prekeys en lotes de 20, keepalive, reconexion; REST sobre el mismo websocket autenticado) + `tresigma/src/real.rs` (`RealBackend`: vinculacion con QR renovable -> lista/chat) + `net.rs` (shim TLS, WebSocket). Un solo hilo, un paso bloqueante por frame (conectar TLS, enviar). Build `--features sim-primary`: fakes en proceso (`sim_net.rs`) y sesion guiada; capturas en docs/screens/unified_*.png. Sin probar contra el servidor autenticado real.
