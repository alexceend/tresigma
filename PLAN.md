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
## Fase 4 — adjuntos pequeños, pulido, hardware real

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
