# Llamadas 1:1 de voz: contestar de verdad y llamar desde la 3DS

Estudio, sin cambios de codigo. Fecha 2026-12-17. Complementa `docs/calls-feasibility.md` (fase 6) y `docs/hw-results/README.md`.
Convencion de evidencia: **[V]** verificado leyendo codigo fuente (ruta citada), **[M]** medido en hardware (hw-results), **[I]** inferido / de memoria / sin verificar.
Fuentes locales: RingRTC v2.78.2 (`ad6559b`) clonado en el scratch de la sesion voxlite, rutas `src/rust/src/...` relativas a ese repo (en adelante `RR`); voxlite `7996770` (`/home/alex/Proyectos/voxlite`); codigo publico de Signal-Android y Signal-Desktop (rama main, leido via raw.githubusercontent.com, sin trafico a servidores de Signal).

## Respuesta corta
- Una 3DS vinculada **puede** iniciar y contestar llamadas 1:1 con clientes reales: Signal Desktop es un dispositivo vinculado y llama con `RingRTC.startOutgoingCall(remoteUserId, hasLocalVideo, localDeviceId)` [V Signal-Desktop `ts/services/calling.preload.ts`, `startOutgoingDirectCall`]. No hace falta ser el primario.
- **Contestar llamadas reales primero** (incoming): voxlite ya hace el papel de *callee* contra un RingRTC real en memoria. Faltan la integracion en la app, el camino de red real (UDP + TURN de Signal) y el UX.
- **Llamar** (outgoing) exige en voxlite un rol de *offerer*: ICE controlling, generacion de Offer, "forking" (varios dispositivos contestan), nominacion. Es trabajo moderado y se puede verificar entero contra el par RingRTC de referencia, sin cuenta.
- Recomendacion: **por fases (staged)**. Fase A = contestar con perfil degradado en Old 3DS. Fase B = llamar. Detalle y riesgos en la seccion 5.

## 1. Senalizacion de llamadas por el canal de mensajes

### 1.1 Contenedor
`Content.callMessage` (campo 3) = `CallMessage { offer=1, answer=2, iceUpdate=3 (repeated), legacy hangup=4?, busy=5?, hangup, opaque, destinationDeviceId, ... }` [I numeros de campo; los nombres [V] en Desktop `protoToCallingMessage`: offer, answer, iceUpdate, busy, hangup, destinationDeviceId, opaque]. El codigo de la app ya modela Offer/Hangup/Busy en `tresigma-core/src/call.rs` y recibe Offer/Hangup en `receive.rs:162-185` [V], ignora Answer/Ice/Busy hoy.
- `Offer { id: u64 callId, type: OFFER_AUDIO_CALL | OFFER_VIDEO_CALL, opaque }`
- `Answer { id, opaque }`
- `IceUpdate { id, opaque }` repetido (varios candidatos por mensaje)
- `Busy { id }`
- `Hangup { id, type, deviceId }`; tipos 0..4 = NORMAL, ACCEPTED, DECLINED, BUSY, NEED_PERMISSION [V `RR src/rust/src/core/signaling.rs:402-410`]. Los "OnAnotherDevice" llevan el `deviceId` del dispositivo que contesto/rechazo/estaba ocupado.
- `Opaque { data, urgency }`: es el transporte de **llamadas de grupo y "ring" de grupo** (`protobuf signaling.proto CallMessage{group_call_message, ring_intention, ring_response}`) [V `RR protobuf/protobuf/signaling.proto:82-112`]. No interviene en 1:1. Se puede ignorar (como hoy).

### 1.2 Que hay dentro de `opaque` en RingRTC 2.78.x
- Solo se aceptan ofertas/respuestas **V4, sin SDP** [V `RR core/signaling.rs:23-30`, `connection.rs:762-880` ("UnknownSignaledProtocolVersion" para el resto]. V1-V3 (SDP+DTLS, DH propio) son legado.
- `signaling.Offer { v4 = 4: ConnectionParametersV4 }`, igual `Answer` [V `signaling.proto:16-23`].
- `ConnectionParametersV4 { public_key=1 (X25519, 32 B), ice_ufrag=2, ice_pwd=3, max_bitrate_bps=5, encode_only_video_codecs=6, decode_only_video_codecs=7 }` [V `signaling.proto:63-77`].
- `IceCandidate { added_V3=2{sdp=1: "candidate:..."} | removed=3{ip=1, port=2} }`; ICE se manda continuamente durante la llamada [V `signaling.proto:30-47`].
- El SDP real (con RED 63, transport-cc, abs-send-time, mid) **no viaja**: lo fabrica RingRTC en cada extremo a partir de V4 y lo munge-a. voxlite lo ignora y por eso necesita las listas de codecs de video no vacias en la Answer [E de voxlite PROVENANCE; coincide con "Unable to munge SDP"].

### 1.3 callId, Accept, hangups
- `callId` = u64 aleatorio generado por el llamante (`CallId::random()`) [V `RR core/call_manager.rs:729-737`].
- Orden en el callee: llega Offer -> la app llama `proceed` -> RingRTC envia la **Answer inmediatamente** (antes de que el usuario conteste) para que ICE conecte mientras suena -> el usuario acepta -> `Accepted` por RTP data (PT 101, SSRC 0xD) -> el llamante pasa a Conectado [V `RR core/connection.rs:786-830, 1446-1470`; ninguna media sale antes de aceptar]. voxlite ya separa `answer()` de `accept()` igual [V voxlite `src/session.rs:102, 198`].
- Colgar: `Hangup` va por RTP data a las conexiones vivas y **por senalizacion a todos los dispositivos** del par (copia de seguridad) [V `RR core/call_manager.rs:1280-1310`, `call.rs:793-860`]. Un callee que rechaza envia `Hangup::Normal` (como ya hace la app en auto-decline) [V `RR call_manager.rs:1339`; `tresigma-core/src/call.rs:44`].
- Ocupado: `Busy{id}` (o `Hangup BUSY`); si el llamante recibe `Busy` del dispositivo X avisa a los demas con `BusyOnAnotherDevice(X)` y termina `RemoteBusy` [V `call_manager.rs:1921-1962`].
- Una oferta con mas de 60 s de edad se descarta (`MAX_MESSAGE_AGE = 60 s`) y el tiempo de espera de la llamada sin respuesta es 60 s (`TIME_OUT_PERIOD`) [V `call_manager.rs:68-69, 341`].
- Contacto no aprobado: Desktop responde `Hangup NEED_PERMISSION` a una Offer de una conversacion no aceptada [V Desktop `calling.preload.ts` ~3460-3480]. Si llamamos nosotros a alguien que no nos tiene aceptados, recibiremos eso.
- Al **iniciar** una llamada Desktop activa `profileSharing` y envia la profile key aparte (`ProfileKeyForCall`), "since call protos don't include it" [V `calling.preload.ts` `startOutgoingDirectCall`]. La app 3DS tendria que mandar un mensaje de profile key (DataMessage con `profileKey` y flag) antes/junto a la Offer, o el otro lado puede tratarlo como desconocido (relay-only, ver 1.6) [I efecto exacto].
- La Offer se marca **urgente** (`urgent=true` en el PUT de mensajes) para despertar a los dispositivos del receptor [V Desktop `handleOutgoingSignaling`: `urgent = ... || Boolean(message.offer)`].

### 1.4 Glare y busy
- Si llega una Offer mientras hay una llamada activa con otro peer o con otro dispositivo del mismo peer -> `Busy` [V `call_manager.rs:2290-2316`, `ReceivedOfferCollision::Busy`].
- Mismo peer y mismo dispositivo, llamada aun no aceptada: **gana el `callId` mas grande**; el que pierde cuelga su llamada y atiende la otra (`GlareLoser`), `callId` igual -> ambos pierden [V `call_manager.rs:2270-2290`].
- Mismo peer, mismo dispositivo y llamada ya conectada -> `ReCall` (el par rellamo, se trata como nueva) [V `call_manager.rs:2297-2299`].
- Una oferta con `destinationDeviceId` distinto del nuestro se descarta [V Desktop RingRTC `Service.ts:1815-1820`; la app ya lo hace en `receive.rs:166`].

### 1.5 Varios dispositivos (fan-out)
- Los mensajes de llamada se envian a la **cuenta** destino: se cifran y envian a cada dispositivo registrado (`sendMessageProtoAndWait` con `recipients=[serviceId]`) [V Desktop `textsecure/SendMessage.preload.ts:2606-2640`]. No se copian a los dispositivos propios del llamante; el estado propio se sincroniza con `SyncMessage.CallEvent` (la app ya lo consume).
- La Offer y los Hangup son **broadcast** (sin `destinationDeviceId`); Answer es siempre unicast (callee -> el dispositivo del llamante) y los ICE del callee tambien; los ICE del llamante son broadcast desde la conexion "padre" [V `RR signaling.rs:425-445`, `connection.rs:1355`, `call_manager.rs:2869-2880`]. En Desktop el unicast se implementa poniendo `destinationDeviceId` y enviando igualmente a todos; el que no coincide lo descarta [V `Service.ts:995-1006, 1815`].
- Por tanto una llamada a una cuenta con movil + 3DS **suena en los dos**. Quien contesta: el callee que acepta; el llamante manda `Hangup(AcceptedOnAnotherDevice(id))` al resto por RTP data y senalizacion y el otro dispositivo deja de sonar [V `call_fsm.rs:360-380, 690-700`]. Nuestro caso inverso (la 3DS rechaza o no esta) no hace parar al movil: solo se manda hangup si el usuario acepto (`should_send_hangup_on_failure`) [V `call.rs:780-790`].
- Como llamante a una cuenta con varios dispositivos, RingRTC hace **forking**: una conexion "padre" envia la Offer a todos con una sola clave X25519 y un solo `ice_gatherer`; por cada `Answer` de un dispositivo distinto crea una conexion hija [V `RR core/call.rs:640-725` `OutgoingParent`/`OutgoingChild`]. Para 1:1 con el movil de alguien y, a lo sumo, su Desktop, un offerer minimo puede aceptar la **primera Answer** y colgar (Hangup Accepted-on-another) a los demas; soportar varias en paralelo no es necesario para un MVP [I decision].

### 1.6 Que dispositivo puede iniciar
Cualquiera con sesion con el par. Desktop (vinculado) lo hace [V]. Android manda `handleOutgoingCall` desde el dispositivo activo; `localDeviceId` se pasa a RingRTC y se usa en `receivedOffer` para que el par sepa a quien responder [V Android `OutgoingCallActionProcessor.java`, `IdleActionProcessor.handleOutgoingCall`]. Prerrequisito de la 3DS: la **lista de relays** `GET /v2/calling/relays` por el WebSocket **autenticado** -> `{relays:[{username,password,hostname,urls,urlsWithIps,ttl}]}` [V Android `CallingApi.kt` y `TurnServerInfo.kt`]. Android mete en la config ICE primero `urlsWithIps` y luego `urls`, con `hostname` para la verificacion TLS [V `SignalCallManager.java:1279-1300`].
Politica de IP: el cliente oculta su IP (solo relay) si **no hay profile sharing con el contacto** o el usuario activo "siempre relay" [V Android `OutgoingCallActionProcessor.java:167`, `IncomingCallActionProcessor.java:107`]. Es decir, para un contacto normal el movil usa tambien candidatos host/srflx; para un desconocido, solo TURN. La 3DS iria **solo-relay** en cualquier caso.

## 2. Que le falta a voxlite

### 2.1 Para contestar una llamada real (incoming)
Ya hay (probado en memoria contra RingRTC v2.78.2): Answer V4, X25519+HKDF, SRTP AES-256-GCM, ICE controlled con nominacion 0xC001, STUN/consent, TURN cliente (probado aislado), mensajes PT 101, jitter, Opus 16 kHz/48 kHz [V voxlite PROVENANCE, `src/`].
Faltan o estan sin probar con un par real (Android/iOS) [I salvo lo marcado]:
1. **Bytes de identidad del HKDF** (resuelto abajo, 2.3).
2. `Session` con TURN **de extremo a extremo**: solo `turn::Client` se probo aislado contra webrtc-rs; sesion + checks ICE + SRTP dentro de allocate/channel no se ha ejecutado [V PROVENANCE "Not verified"]. TURN sobre TCP/TLS e IPv6 no existen: solo UDP/IPv4. Signal publica `turn:...?transport=udp`, tcp y tls en `urls` [V TurnServerInfo.urls; los esquemas concretos [I]].
3. Orden de llegada: los `IceUpdate` pueden llegar **antes** de que la sesion exista (hay que bufferizarlos junto al Offer) [V RR guarda hangups/ice pendientes `call_manager.rs:1842, 1899`].
4. Candidatos del par: `parse_candidate` solo entiende candidatos UDP con IP literal; mDNS/TCP/IPv6 se ignoran (ok para solo-relay) [V `ice.rs:171`].
5. RTCP: solo se mandan Receiver Reports vacios; el par real usa transport-cc/NACK/REMB. Con 20 ms y 16 kbps es probable que baste; el par puede bajar el bitrate o mostrar mala calidad [I; solo se vio con RingRTC loopback].
6. Hangup multi-dispositivo y "esta sonando en otro": la app ya ve `Hangup ACCEPTED/DECLINED` y sync `CallEvent`; falta enlazarlo a la sesion en curso (cancelar el timbre) [V `receive.rs`, voxlite "not verified"].
7. Perfil de audio: el par envia 60 ms/32 kbps/48 kHz; decodificar a 16 kHz cuesta ~3.6 ms por paquete de 60 ms = 6 % [M hw-results: Opus dec 48 kHz 2.19 ms/20 ms; el 9.4 % total ya estimado]. El perfil de envio degradado (16 kHz, c0-1, 20 ms, 16 kbps) es 27.7 % enc+dec [M]. Que el par **acepte** 20 ms y 16 kbps esta probado solo con RingRTC loopback [V PROVENANCE: peer receive 16.7 pkt/s a Old3ds].
8. Reloj/permisos: ndsp/DSP firmware, micro (16 364 Hz -> 16 000 Hz) [V calls-feasibility 5; audio ya existe en `tresigma-audio`].

### 2.2 Para llamar (outgoing): gap de voxlite
voxlite solo tiene `Session::answer`. Para el rol *offerer* [I salvo lo dicho]:
1. `Session::offer()`: generar secreto X25519 + ufrag/pwd; emitir `Offer{v4}` y esperar `Answer`. Derivar claves con roles invertidos (la clave "offer" cifra llamante->callee; en el llamante `Tx::new(offer)`, `Rx::new(answer)`) [V RR `connection.rs:2417-2455`, roles 770-771 / 869-870].
2. **ICE controlling**: enviar `ICE-CONTROLLING` + tie-breaker, **nominar** (el par libwebrtc usa 0xC001 propio al ser controlling; como controlling hay que decidir con que atributo nominar. El par solo acepta `USE-CANDIDATE`? [I: sin verificar; en la direccion contraria voxlite vio 0xC001 que libwebrtc usa; ante duda mandar ambos]). voxlite hoy descarta checks con `ICE-CONTROLLED` (sin cambio de rol) [V `ice.rs:107-110`]. Hace falta resolucion de conflicto de rol (RFC 8445 7.3.1.1).
3. Candidatos locales: solo-relay desde el TURN (`Allocate` -> relayed address -> candidato `typ relay`), mandar por `IceUpdate` (ya hay `format_candidate`). Hay que enviar ICE por *broadcast* desde el padre [V `connection.rs:1355`].
4. `Accepted`: el llamante **recibe** `Accepted` por RTP data (no lo envia) y solo entonces pasa a Conectado/audio; hay que tratar la espera (timbre) y `TIME_OUT_PERIOD 60 s` [V `connection.rs:1975-2040`]. voxlite ya decodifica `Message.accepted` pero no cambia estado por el.
5. Multi-Answer/forking: tomar la primera Answer; ignorar y colgar las siguientes (`AcceptedOnAnotherDevice`) [I].
6. Glare/Busy en la app (comparar callIds, enviar `Busy`) y Hangup con `deviceId`. Sencillo, en `tresigma-core`.
7. En la capa app: relays por WebSocket autenticado (hoy sin implementar [V grep del repo: `calling/relays` solo aparece en docs]), pedir antes de llamar; `ProfileKeyForCall`; UI de marcado; historial (`CallState::Outgoing*` ya existe [V call.rs:25-26]).
8. Verificacion: el harness `interop/` solo cubre voxlite como callee; hay que invertirlo (RingRTC como callee en el binario `direct`) [I; mismo patron `CallManager` + `NativePlatform` + `InjectableNetwork` [V reference-peer.md]].

### 2.3 Bytes de identidad en el HKDF (resuelto)
**Resultado: 32 bytes en crudo (clave publica DJB X25519/Curve25519), SIN el byte de tipo 0x05.**
Evidencia:
- RingRTC no define el formato; solo concatena lo que recibe del app: `info = "Signal_Calling_20200807_SignallingDH_SRTPKey_KDF" || caller_identity_key || callee_identity_key` [V `RR src/rust/src/core/connection.rs:2417-2440`]. Al procesar una Offer (callee): `caller = received.sender_identity_key`, `callee = received.receiver_identity_key`; al procesar una Answer (llamante): `callee = sender_identity_key`, `caller = receiver_identity_key` [V `connection.rs:770-771` (answer) y `869-870` (offer)]. Es decir, **"sender" es siempre la identidad remota y "receiver" la local**.
- Signal Desktop: `senderIdentityKey = senderIdentityRecord.publicKey.subarray(1); // Ignore the type header, it is not used.` y lo mismo para `receiverIdentityKey` (registro de identidad de nuestro ACI) [V `Signal-Desktop ts/services/calling.preload.ts:3443, 3455`].
- Signal Android: `WebRtcUtil.getPublicKeyBytes(...)` = `new ECPublicKey(identityKey).getPublicKeyBytes()`, aplicado a la identidad remota y a `SignalStore.account().getAciIdentityKey().getPublicKey().serialize()` [V Android `WebRtcUtil.java:35-38`, `WebRtcActionProcessor.java:253-264`, `OutgoingCallActionProcessor.java:224-227`]. `publicKeyBytes` (libsignal `ECPublicKey.kt`) es la clave sin tipo (`KEY_SIZE = 33` serializada; `fromPublicKeyBytes` exige 32) [V libsignal `java/shared/.../ECPublicKey.kt`]; en Rust `PublicKey::public_key_bytes()` devuelve el `DjbPublicKey` de 32 B [V `vendor/libsignal/rust/core/src/curve.rs:107-111`]. iOS: no leido [I; mismo contrato por el FFI `senderIdentityKey/receiverIdentityKey` en `ringrtc.h`].
- La cuenta vinculada usa la **misma identidad ACI** que el telefono (Desktop lo lee con `getIdentityRecord(ourAci)`) [V Desktop]. En la app: `store.get_identity_key_pair()` (nuestra) y `get_identity(address)` (la del par), 33 B serializados -> quitar el primer byte [V `tresigma-core/src/store.rs:128-141`; el recorte es la accion a hacer].
- Arma del harness: voxlite recibe `caller_identity`/`callee_identity` como `&[u8]` arbitrarios, y el harness usa `b"caller"`/`b"callee"` [V voxlite `src/keys.rs`, `interop/src/main.rs:172, 209`]. **Coincide en estructura y orden** (llamante primero) pero **no es un vector real**: no demuestra los 32 B crudos. Es una decision de capa app, no un bug de voxlite; conviene anadir un test que fije "se pasan 32 B crudos".
- Lo unico que seguira sin demostrarse sin cuenta real es que la clave **almacenada del par** en la 3DS sea la que ese par usa (p.ej. tras un cambio de numero de seguridad): una discrepancia se vera como SRTP que no descifra (llamada muda), no como error visible [I].

## 3. Red, CPU y sockets de la 3DS

### 3.1 WiFi
- Old/New 3DS usan 2.4 GHz con 802.11b/g (y la tabla de Nintendo tambien lista WPA/WPA2-PSK TKIP/AES) [V web: Nintendo Support "Compatible Wireless Modes and Wireless Security Types" https://en-americas-support.nintendo.com/app/answers/detail/a_id/498/p/604/c/871; busqueda 2026-12-17]. New 3DS y n: no verificado [I].
- 20 ms por paquete es modesto en ancho de banda (16 kbps + ~40 B de cabecera IP/UDP/SRTP/TURN por paquete = ~32 kbps con 50 pkt/s), irrelevante frente a 802.11g. Lo que importa es **latencia/jitter/perdida** por 2.4 GHz saturado, el ahorro de energia del radio (beacon/DTIM) y los reintentos de MAC. **No hay medidas** en 3DS real (hw-results: "No medido: WiFi") [M no medido]. Planificar: jitter buffer 60-120 ms [I de calls-feasibility], PLC/FEC de Opus, y medir antes de prometer calidad.
- Con TURN la ruta es 3DS -> servidor TURN de Signal -> par; sumar el RTT al servidor; el audio ya trae >40 ms de retraso entre codec y buffers.

### 3.2 libctru
Verificado en `/opt/devkitpro/libctru/include`: `poll()` (poll.h:23), `socInit()` con buffer alineado a 0x1000 (soc.h:105), `SOCU_ShutdownSockets`, y `std::net::UdpSocket` ya funciona en la app (un Binding STUN real, calls-feasibility 2.4) [V]. Sockets no bloqueantes con `fcntl`/`MSG_DONTWAIT` y `poll`: disponibles via el devoptab de libctru [V cabecera; semantica exacta [I]]. Coste de IPC por `sendto/recvfrom` a 100 pkt/s: **no medido** [M no medido], es el riesgo mayor de CPU junto a Opus.

### 3.3 Nucleos de CPU
- En Old 3DS la aplicacion tiene un nucleo. `threadCreate(..., core_id)` : "Processor #1 is the system core. If APT_SetAppCpuTimeLimit is used, it is possible to create a single thread on this core" [V `libctru include/3ds/thread.h:42-43`]. Es decir **si** se puede un hilo en el nucleo del sistema, pero con un **tope de tiempo** fijado por `APT_SetAppCpuTimeLimit(percent)` (apt.h:515) y el sistema (red, WiFi, audio DSP) tambien lo usa. Rango/valores exactos: **no verificados** (de memoria 5-80 %; 3dbrew devolvio 403) [I]. Util para meter la codificacion Opus en el hilo del syscore, pero lo mas seguro es **no depender de ello**: el presupuesto se disena para un nucleo.
- New 3DS: nucleos extra (#2) solo con el bit 0x2000 del exheader; `osSetSpeedupEnable` a 804 MHz [V thread.h:44 + calls-feasibility, sin medir].

### 3.4 Presupuesto medido (Old 3DS, `docs/hw-results/README.md`) [M]
| Perfil | Coste |
|---|---|
| Opus enc+dec 16 kHz, c0-1, 20 ms | 27.7 % de un nucleo |
| AES-GCM-256 por paquete 60 B / 240 B | 61 / 182 us (<= 0.4-1 % a 100 pkt/s) |
| Opus dec 48 kHz 20 ms | 2.19 ms (el par envia 60 ms/48 kHz: ~6-9 % de un nucleo) |
| Opus enc+dec 48 kHz, c9, 60 ms (perfil por defecto de Signal) | 84-88 %, **no viable** |
| c5 / c2 | 64 % / 55 %, demasiado |
Estimacion de total con perfil degradado: 35-40 % + E/S, micro, remuestreo (16364->16000 Hz), ndsp y UI sin medir [M parcial / I]. Regla: mantener < 60 % sostenido.

## 4. Lista de huecos, esfuerzo y que se puede probar

Esfuerzos [I] en dias de trabajo de una persona, incluyendo tests.

### 4.1 Contestar llamadas reales (fase A)
| Hueco | Donde | Esfuerzo |
|---|---|---|
| Identidad cruda 32 B + test | app + voxlite test | 0.5 |
| Bufferizar ICE/Hangup anteriores a la Session; mapa por callId | `tresigma-core` | 1 |
| Recibir Answer/Ice/Busy en `receive.rs` (hoy se descartan) | core | 1 |
| Relays: `GET /v2/calling/relays` por WS autenticado + cache por `ttl` | core | 1-2 |
| Bucle de red real: UDP no bloqueante, `poll`, reloj, TURN allocate/permission/channel/refresh | app 3DS + voxlite | 3-4 |
| `Session` + TURN de extremo a extremo contra `turn` de webrtc-rs en `interop/` | voxlite | 2 |
| Audio: micro->resample->`push_pcm`, `pull_pcm`->ndsp, mute | `tresigma-audio` | 3 |
| UX: pantalla "entrante", aceptar/rechazar, colgar, "contestada en otro dispositivo" | `tresigma` | 2-3 |
| Pruebas con RingRTC de referencia (ya hay) + perdida/jitter simulados | interop | 2 |
Total aprox. **15-20 dias**. Riesgo principal: medir CPU/WiFi reales y la aceptacion por el par del perfil degradado.

### 4.2 Llamar (fase B, tras A)
| Hueco | Esfuerzo |
|---|---|
| `Session::offer()` + claves invertidas + rol controlling + resolucion de conflicto de rol | 3-4 |
| Allocate TURN como llamante, candidato relay saliente, ICE broadcast | 1-2 |
| Esperar `Accepted`; temporizadores (60 s); cancelar | 1 |
| Primera Answer + Hangup `AcceptedOnAnotherDevice` al resto; Busy/glare; ProfileKeyForCall | 2-3 |
| Harness inverso: RingRTC `direct` como callee, injectable network | 3 |
| UI de marcado, historial | 2 |
Total aprox. **12-15 dias** adicionales (reutiliza casi todo de A).

### 4.3 Que se puede verificar sin cuenta real (no genera trafico a Signal)
- Todo el protocolo de media y ICE/SRTP/Accepted/Hangup entre voxlite y el RingRTC v2.78.2 de referencia, en memoria, con perdida y jitter simulados [V reference-peer.md]; el rol offerer con el harness invertido [I].
- TURN contra un servidor local (`turn` crate) [V].
- Serializacion de `CallMessage` y flujo de decisiones (glare/busy/hangups) en `tresigma-core` con tests tipo `e2e.rs:376-460` [V ya existen para Offer/Hangup].
- CPU en Old 3DS con `tresigma-calls` y un par simulado por LAN (sin Signal).

### 4.4 Que solo puede probar el usuario
Una llamada real entre su telefono y la 3DS, con TURN reales de Signal, el `urlsWithIps` real, el formato de identidad real, los RTCP del cliente real y el WiFi real. Procedimiento seguro:
1. Cuenta propia del usuario con el movil como primario y la 3DS vinculada (ya lo esta). Empezar con la 3DS **con la pantalla de aviso** y un interruptor "llamadas experimentales" apagado por defecto.
2. **Paso 1: solo senalizacion.** La 3DS contesta una llamada del movil de **otra persona de confianza** o de un segundo telefono; sin enviar audio (`accept` deshabilitado) durante 20 s; ver que ICE conecta (estado "Conectado" en pantalla) y que el movil no reporta error. Colgar desde el movil.
3. **Paso 2: audio unidireccional** (la 3DS solo recibe), 30 s.
4. **Paso 3: ambos sentidos**, 60 s, con la consola enchufada y modo avion apagado; registrar CPU (`svcGetSystemTick`), paquetes perdidos, RTT al TURN y bateria.
5. **Paso 4 (fase B):** llamar desde la 3DS al movil del propio usuario (otra cuenta). Mismo escalado. Mantener una forma de colgar por boton fisico.
6. Limites: no mas de 2 minutos por prueba al principio, un solo contacto, sin llamadas de grupo/video. Si algo falla, la app debe volver a "rechazar con Hangup Normal" (el fallback actual).

## 5. Recomendacion: **por fases (staged)**
- **Go** para fase A (contestar), con perfil degradado en Old 3DS y "relay-only". El mayor riesgo es de calidad, no de viabilidad: el protocolo ya interopera en memoria y el coste de CPU medido cabe (27.7 % + E/S) si el par acepta 16 kbps.
- **Go condicionado** para fase B (llamar): se apoya en A y en el harness inverso; no empezar antes de que A suene bien en el hardware del usuario.
- **No-go** de salida a "producto": no prometer calidad hasta tener medidas de WiFi/IPC; **no-go** para el perfil por defecto de Signal en Old 3DS (84-88 %).
Riesgos:
- Bateria y calor: con ~40 % de CPU + radio WiFi activo sin power-save, la bateria de una Old 3DS dura una fraccion de su uso normal; no medido [I].
- Calidad: bitrate 16 kbps a 16 kHz es "voz telefonica"; el par real puede ajustar bitrate en contra (RTCP, `ReceiverStatus.max_bitrate_bps`) [V mensaje existe; efecto [I]].
- Retardo: jitter buffer 60-120 ms + TURN + codec 20 ms: conversacion usable pero con eco/solapes; sin AEC (altavoz+micro de la consola) se oira eco con altavoz; recomendar auriculares [I].
- Compatibilidad: el par de produccion (iOS/Android) puede usar un perfil de medios distinto al de la referencia (PT, RED); voxlite admite solo PT 102 [V PROVENANCE] y lo descubrio empiricamente.
- Seguridad: la identidad cruda en el HKDF tiene que ser exacta; las claves y los relays no se registran en logs.
Primer hito visible para el usuario: **"suena la llamada en la 3DS, se contesta y se oye al otro lado"** (voz entrante a 16 kHz, el micro mudo), y a continuacion el micro. Hito 2: "llamar desde la 3DS".
