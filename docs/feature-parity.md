# Paridad de funciones con Signal sin bajar la seguridad (investigacion)

Estado: investigacion, SOLO documentacion. No se ha cambiado codigo ni se ha enviado trafico a Signal (ni autenticado ni CDN). Base: rama `research/feature-parity` sobre `abafb7e` (master + perfiles/contactos). Fecha de lectura de fuentes publicas: 2026-12-18.

Convencion de etiquetas (cada afirmacion lleva una):
- `[verificado: X]` = verificado en codigo/fuente; X es una ruta del repo (relativa a la raiz), de `vendor/libsignal` o una URL/repositorio publico leido por `gh`/web (Signal-Android `main`, Signal-Desktop `main`).
- `[inferido]` = deduccion, memoria o estimacion no comprobada contra el servidor real ni en hardware. Las cifras de CPU/heap/dias son siempre estimaciones salvo que cite una medicion.
- Abreviaturas de fuentes: SS.proto = `protos/SignalService.proto` de Signal-Desktop; Stor.proto = `StorageService.proto` de Signal-Android (`lib/libsignal-service/src/main/protowire/`); Desk = Signal-Desktop; And = Signal-Android.

Lo que NO se ha podido comprobar: el comportamiento real del servidor de produccion (nada se ha contactado), ni ninguna cifra en la 3DS salvo las de `docs/hw-results/README.md`.

---

## 1. Inventario: que hace el cliente hoy

Trabajo en ramas hermanas aun NO integradas en esta base (`feat/groups`, `feat/stickers-webp`) se lista aparte.

| Area | Estado | Evidencia |
|---|---|---|
| Vinculacion como dispositivo secundario (QR, ProvisionMessage, `PUT /v1/devices/link`) | Implementado; contra servidor real solo parcialmente probado (el usuario ya recibe mensajes en una Old 3DS real segun comentario de trust roots) | [verificado: tresigma-core/src/flow.rs, provisioning.rs, docs/linking-protocol.md; receive.rs:17-19 menciona "seen on a real Old 3DS"] |
| Texto 1:1 recibir (DoubleRatchet, PreKey, sealed sender) | Implementado. Sealed sender: raiz de confianza de produccion unica (cert id 3) | [verificado: tresigma-core/src/receive.rs decrypt(), TRUST_ROOTS_B64] |
| Texto 1:1 enviar | Implementado, SIEMPRE "identificado" (no sealed), con copia `SyncMessage.Sent` a otros dispositivos propios; reintentos 409/410 (max 4) | [verificado: tresigma-core/src/send.rs cabecera, engine.rs deliver()] |
| Recibos de entrega/lectura (enviar y recibir) | Implementado. `receipts.delivery`/`receipts.read` por defecto TRUE desde el fichero `settings`; solo se anuncian lecturas de los ultimos 3 dias; recibos de lectura se sincronizan desde el telefono (`SyncMessage.Read`) | [verificado: engine.rs Engine::new, RCPT_WINDOW_MS, mark_read(); receive.rs Parsed::ReadSync] |
| Adjuntos recibir (foto, nota de voz) | Implementado: solo el primer adjunto del mensaje, descarga bajo demanda, AES-CBC+HMAC+digest, tope 4 MiB; foto <=400x240 con miniatura 64x64; el blob nunca se guarda, solo el puntero | [verificado: docs/attachments.md, receive.rs text_and_att(), store.rs Message.att] |
| Audio recibir | AAC-LC ADTS/M4A y MP3 con symphonia; Opus decodificable (llamadas) | [verificado: docs/attachments.md; PLAN.md Fase 5] |
| Nota de voz enviar | MP3 (rama feat/send-voice ya fusionada en el log) con subida a CDN | [verificado: git log `2bd027f Merge master into feat/send-voice`; docs/voice-send.md; engine.rs enqueue_att] |
| Llamadas | Solo fallback: Offer -> aviso + `Hangup(NORMAL)` (ajuste `calls.auto_decline`, por defecto false en el engine), historial por Hangup y `SyncMessage.CallEvent`. Sin audio | [verificado: receive.rs Parsed::Offer/Hangup/CallSync; engine.rs auto_decline; docs/calls-outgoing.md] |
| Perfiles: nombre y avatar | Implementado: `GET /v1/profile/{aci}/{version}`, nombre AES-GCM con la profile key, avatar desde `cdn.signal.org/<path>`, miniatura 24x24; JPEG/PNG (WebP -> circulo con inicial) | [verificado: engine.rs prof_step(), bg_start(), BG AvDec; profile.rs THUMB=24; tresigma-media/src/decode.rs:76-77 rechaza GIF y WebP] |
| Profile key de contactos | Se aprende SOLO de `DataMessage.profileKey` (mensajes entrantes y transcripts); no hay Storage Service | [verificado: receive.rs interpret(); engine.rs learn_key()] |
| Nombres de contacto (agenda del telefono) | `SyncMessage.Request{CONTACTS}` al vaciarse la cola (cada 10 min hasta la primera respuesta, luego diario); blob de contactos (CDN) -> fichero `cn` `aci<TAB>nombre` | [verificado: engine.rs request_contacts(), apply_contacts()] |
| Almacenamiento cifrado | Argon2id(4 MiB, t=3) -> clave de datos; ChaCha20-Poly1305 por fichero con AAD = ruta logica; bloqueo por inactividad/APT | [verificado: docs/encrypted-storage.md; tresigma-core/src/crypt.rs] |
| Secretos persistidos | `Account` guarda el AEP (solo para la clave de storage de solo lectura, ver docs/storage-contacts.md) pero NO material PNI en vinculaciones nuevas; si guarda password, identidad ACI, prekey firmada, kyber last resort, profile key propia | [verificado: tresigma-core/src/flow.rs:15-35 comentario "Not persisted on purpose"; `git log -S account_entropy_pool` -> b0e6bc1] |
| Historial | Log por hilo `msg/<aci>`, max 200 mensajes, cuerpo <= 8 KiB, puntero <= 2 KiB; registro `ts u64 | flags | len | cuerpo | [att]`; flags bits 0-6 usados (bit7 libre) | [verificado: tresigma-core/src/store.rs MessageDb] |
| Grupos | NO en esta base. `feat/groups` (stage 1): enrutado por master key, Sender Key store, solo lectura. Hoy un mensaje con `groupV2` se ignora ("group message") | [verificado: receive.rs interpret(); `git log master..feat/groups`] |
| Stickers | NO en esta base. `feat/stickers-webp`: decodificador WebP y recepcion de `DataMessage.sticker` | [verificado: `git log master..feat/stickers-webp`; en esta base decode.rs rechaza WebP] |
| Ignorado explicitamente | typing, reacciones, quotes (se muestra el texto sin la cita), edits (`Content.editMessage` -> "unsupported content"), borrados (`DataMessage.delete` sin cuerpo -> "data message without text"), temporizadores (`expireTimer` declarado pero nunca leido), view-once, mentions, previews, `SyncMessage.Keys/Blocked/Configuration/Verified/MessageRequestResponse` | [verificado: receive.rs interpret() y su ultimo `Err(...)`; tresigma-core/proto/Messaging.proto DataMessage no declara quote, reaction, delete, isViewOnce, preview, sticker, bodyRanges] |
| Pruebas offline | Servidor simulado en proceso (`sim_net.rs`, feature `sim-primary`), e2e en `e2e.rs` (sealed sender, 409/410, llamadas, tamanos), tests de recibos en `sim_net.rs` | [verificado: tresigma-core/src/sim_net.rs, e2e.rs, sim.rs] |

Defectos de correctitud/privacidad YA presentes (derivados del inventario, no hipoteticos), por orden de gravedad:

1. Cambio de clave de un contacto = mensajes perdidos y contacto inenviable para siempre (ver seccion 4). [verificado: store.rs is_trusted_identity ignora `Direction`; receive.rs convierte el error en `Event::Undecryptable` con ack 200]
2. Mensajes con temporizador (`expireTimer`) se guardan indefinidamente y los mensajes que enviamos a una conversacion con temporizador NO llevan `expireTimer` (el emisor "rompe" el chat efimero). [verificado: send.rs text_content() solo pone body+timestamp; store.rs Message sin campo de caducidad]
3. "Eliminar para todos" no se aplica: el texto borrado por el emisor sigue en la SD y en pantalla. [verificado: receive.rs; DataMessage del repo sin `delete`]
4. Los recibos de lectura se envian con el valor por defecto TRUE del fichero `settings`, no con la preferencia del usuario en el telefono (el `ProvisionMessage` trae `readReceipts` y se descarta). [verificado: provisioning.rs solo usa `read_receipts` en datos de prueba; engine.rs Engine::new setting_bool("receipts.read", true)]
5. Se envian recibos (y se piden perfiles) a cualquier remitente, incluidos desconocidos (equivalente a aceptar una "solicitud de mensaje" sin preguntar). [verificado: engine.rs handle() rcpt_queue sin comprobar si el hilo es conocido]
6. Una foto "ver una vez" se puede abrir las veces que se quiera; una edicion no actualiza el texto mostrado. [inferido de que isViewOnce/editMessage no se parsean: receive.rs]

---

## 2. Tabla de funciones de Signal

Columnas: proto = superficie de protocolo; "necesaria" = si hace falta para correctitud/seguridad (C) o es comodidad (U); coste = CPU/heap/UI en Old 3DS (estimado salvo cita); dias = esfuerzo de implementacion + pruebas offline; riesgo = riesgo de seguridad de anadirla; P = prioridad.

Referencias comunes: campos de DataMessage/Content/SyncMessage de [verificado: SS.proto de Desk, https://github.com/signalapp/Signal-Desktop/blob/main/protos/SignalService.proto].

| Funcion | Proto / endpoint | Necesaria | Coste Old 3DS | Dias | Riesgo | P |
|---|---|---|---|---|---|---|
| Mensajes efimeros: RECIBIR y respetar | `DataMessage.expireTimer=5`, `expireTimerVersion=23`, `flags=EXPIRATION_TIMER_UPDATE(2)`; `SyncMessage.Sent.expirationStartTimestamp=4`; `Configuration`/AccountRecord.universalExpireTimer (Stor.proto 17) | C (seguridad: el emisor espera borrado) | CPU nulo; heap nulo; UI: icono/cuenta atras. Borrado = reescribir un fichero de hilo (ya se hace en cada append) | 4 | Bajo (solo borra) | P0 |
| Mensajes efimeros: ENVIAR con el temporizador del hilo | `DataMessage.expireTimer` en `send::text_content/att_content` y en el `Sent` (con `expirationStartTimestamp`) | C (sin esto rompemos la privacidad del interlocutor) | nulo | (incl. arriba) +1 para UI de ajuste del temporizador | Bajo | P0 |
| Eliminar para todos (recibir) | `DataMessage.delete{targetSentTimestamp=1}` (SS.proto Delete). Autor = remitente del envelope; ventana temporal la impone el cliente emisor [inferido] | C (privacidad) | nulo | 1.5 | Bajo; validar que el borrado lo manda el autor del mensaje objetivo (clave `(autor, ts)`) | P0 |
| Eliminar para todos (enviar) | mismo mensaje con `delete` + transcript Sent | U | nulo | 1 | Bajo | P2 |
| Editar mensaje (recibir) | `Content.editMessage=11{targetSentTimestamp=1, dataMessage=2}`; `SyncMessage.Sent.editMessage=10` | C menor (se muestra texto obsoleto) | nulo | 2 | Bajo; solo aplicar si autor == autor original | P1 |
| Respuestas/citas | `DataMessage.quote=8{id, authorAci, text, attachments, bodyRanges}` | U | Texto de cita en burbuja: poco CPU, 2-3 lineas de UI | 2 (mostrar cita), +1 para citar al enviar | Bajo (texto no confiable: limitar longitud) | P2 |
| Reacciones | `DataMessage.reaction=16{emoji, remove, targetAuthorAci, targetSentTimestamp}` (sin cuerpo: hoy descartada) | U | Fuente 3DS sin emojis (`ui/font_data.rs`) [inferido]: mostrar como texto/letra | 2 | Bajo | P2 |
| Ver una vez | `DataMessage.isViewOnce=14`, `SyncMessage.viewOnceOpen=11` | C menor (intencion del emisor) | nulo: tras la primera apertura borrar el puntero | 1.5 | Bajo | P1 |
| Menciones | `DataMessage.bodyRanges=18` (`BodyRange` con mencion + U+FFFC en el cuerpo) | U (hoy el U+FFFC se pinta como glifo raro) [inferido] | nulo | 1.5 | Bajo | P2 |
| Previews de enlaces (recibir) | `DataMessage.preview=10{url,title,description,image(AttachmentPointer),date}` | U | La imagen reutiliza el pipeline de adjuntos; NUNCA abrir la URL (rastreo) | 2 | Medio si se cargara la URL: por eso solo mostrar titulo/descripcion | P2 |
| Previews de enlaces (enviar) | requiere pedir la URL a un tercero desde la consola | U | alto (HTTP+HTML en una Old 3DS) | - | ALTO (filtra IP/consulta, SSRF-like) | SKIP |
| Solicitudes de mensaje / filtro de spam | `SyncMessage.messageRequestResponse=14{threadAci, type ACCEPT/DELETE/BLOCK/SPAM}`; estado "aceptado" viene en StorageService (`whitelisted`, `hidden`) o se infiere (hilo con mensaje saliente o nombre en `cn`) | C (no confirmar presencia a desconocidos) | nulo | 2 | Bajo; es una restriccion | P1 |
| Bloqueo | `SyncMessage.Request{BLOCKED=3}` + `SyncMessage.blocked=6{blockedAcis=6...}`; bloqueo lo aplica el cliente (el servidor de mensajes no lo conoce) [inferido] | C (privacidad, evitar responder a bloqueados) | nulo | 1.5 | Bajo | P1 |
| Numeros de seguridad / verificacion | `libsignal_protocol::fingerprint::Fingerprint::new(version, iterations, local_id, local_key, remote_id, remote_key)` + `display_string()` (60 digitos) [verificado: vendor/libsignal/rust/protocol/src/fingerprint.rs:196-213]; `SyncMessage.verified=7`; ContactRecord.identityState/identityKey (Stor.proto 4-5) | C | 5200 iteraciones SHA-512 por clave: ~decenas de ms [inferido]; 60 digitos caben en la pantalla inferior; escanear QR de otro movil no posible (camara 0,3 MP) -> solo comparacion visual | 3 (ver seccion 4) | Bajo | P0 (bloque junto al cambio de clave) |
| Cambio de clave (manejo) | `IdentityKeyStore::is_trusted_identity(direction)`, `save_identity -> IdentityChange` | C (hoy pierde mensajes) | nulo | 3 | Ver seccion 4 | P0 |
| Indicadores de escritura | `Content.typingMessage=6{timestamp, action STARTED/STOPPED}`; ajuste en `Configuration.typingIndicators=3` / AccountRecord 8 | U | Recibir: nada en pantalla salvo "escribiendo..." (barato). Enviar: un envio por pulsacion (trafico y bateria; filtra actividad) | recibir 1; enviar 1.5 | Enviar = filtra metadatos de actividad: DESACTIVADO por defecto | P2 (recibir), SKIP (enviar por defecto) |
| Sincronizar ajustes de recibos/typing | `ProvisionMessage.readReceipts=7` (al vincular) [verificado: tresigma-core/proto/Provisioning.proto]; `SyncMessage.configuration=9{readReceipts=1, unidentifiedDeliveryIndicators=2, typingIndicators=3, linkPreviews=6}`; `Request{CONFIGURATION=4}` | C (hoy ignoramos la preferencia) | nulo | 1 | Bajo | P0 |
| Nota a si mismo | Sent transcript con destino = nuestro ACI (ya soportado en envio: `o.dest == own`); recepcion de transcript por `sent.destination == aci` | U | nulo | 0.5 (UI hilo propio; engine ya lo gestiona) | Bajo | P1 |
| Archivados / fijados / silenciados | Solo en StorageService: ContactRecord `archived=11, mutedUntilTimestamp=13, markedUnread=12`; AccountRecord `pinnedConversations=14` | U | Requiere Storage Service (seccion 3) | 1 sobre la base de Storage | Bajo | P2 |
| Nombres de contactos por Storage Service | ContactRecord `givenName=6, familyName=7, systemGivenName=17, systemFamilyName=18, nickname=22` (Stor.proto) | U | Ver seccion 3 | 8-10 (todo el servicio) | Medio (nueva clave) | P2 |
| Privacidad de usuario / numero de telefono | `AccountRecord.phoneNumberSharingMode=12`, `unlistedPhoneNumber=13`; certificado de remitente con `includeE164` [parametro existe: And lib/network/.../CertificateApi.kt; semantica inferida] | C si se envia sealed (no filtrar nuestro E164 al receptor) | nulo | (incl. sealed) | Medio: ver abajo | P1 con sealed |
| Envio sealed sender (UD) | `GET /v1/certificate/delivery` [verificado: Desk WebAPI.preload.ts `deliveryCert`]; cabecera `Unidentified-Access-Key` [verificado: Desk WebAPI.preload.ts:520]; clave de acceso = `ProfileKey::derive_access_key()` [verificado: vendor/libsignal/rust/zkgroup/src/api/profiles/profile_key.rs:67]; `sealed_sender_encrypt` ya usada en tests [verificado: tresigma-core/src/e2e.rs:245] | C de privacidad (metadatos), ver analisis | +1 GET por dia (certificado ~24h [inferido]); cifrado extra: ECDH+AES-GCM-SIV, ms; sin cambio de heap relevante | 3 | Medio-bajo: gestion de la clave de acceso (derivada de profile keys ya guardadas) | P1 |
| Pantalla segura (screen security) | Es de plataforma Android/Desktop; en 3DS no hay captura de pantalla accesible a otras apps, pero SI hay hook APT + bloqueo por inactividad (ya hecho) | - | - | 0 | - | Cubierto (docs/encrypted-storage.md) |
| Registration lock / PIN | No aplica a dispositivos vinculados | - | - | - | - | SKIP |
| Historias (stories) | `Content.storyMessage=9` | - | alto | - | - | SKIP (cabecera `X-Signal-Receive-Stories: false` ya recomendada en docs/linking-protocol.md) [verificado: docs/linking-protocol.md seccion 2] |
| Pagos | `DataMessage.payment=20` | - | - | - | filtraria claves de dinero | SKIP (y no deserializar: ver 3.6) |
| Llamadas | docs/calls-outgoing.md; hoy fallback sin audio | U | Medido: perfil degradado Opus 27.7% de un nucleo en Old 3DS [verificado: docs/hw-results/README.md] | fuera de este documento | Medio | P2 (tras mediciones) |
| Envio a grupos (Sender Keys) | `SenderKeyDistributionMessage` (`Content.senderKeyDistributionMessage=7`), envio multi-destinatario `PUT /v1/messages/multi_recipient` con `Group-Send-Token` o UD [inferido: sin comprobar ruta exacta] | U (grande) | SenderKey: cifrado simetrico barato; el coste es membresia | 10+ | Medio (membresia, tokens de envio de grupo) | P2 tras recibir |
| Grupos v2: gestion | zkgroup + `groups.signal.org/v2/groups` (credenciales `GET /v1/certificate/auth/group` [verificado: Desk WebAPI.preload.ts:848]), `GroupContextV2.masterKey/revision` | U | zkgroup en ARM11: no medido; poksho/ristretto ya se usan en `profile.rs` | 12+ | Medio-alto (muchas primitivas nuevas) | P2 |
| Copias de seguridad / transferencia | Backup key derivada del AEP (`BackupKey::derive_from_account_entropy_pool`, HKDF `20240801_SIGNAL_BACKUP_KEY`) [verificado: vendor/libsignal/rust/account-keys/src/backup.rs:47-50] | - | - | - | MUY ALTO: necesitaria el AEP persistente | SKIP |
| Fotos de perfil (propia y ajenas) | Ver 2.1 | U (hoy no se muestran) | ya existe el pipeline; falta acertar con la ruta/CDN | 1-2 | Bajo | P1 |
| Stickers | Ver 2.1 | U | WebP VP8/VP8L en ARM11: ver rama stickers-webp (bench 3DS sin cifra aqui) | 2-3 sobre la rama | Bajo si se acota tamano | P1 |
| Vista previa de foto al abrir el chat | `AttachmentPointer.blurHash=12`, `width=9`, `height=10`; la miniatura real exige descargar el blob | U | Ver 2.1 | 2-3 | Bajo-medio (cache de miniaturas en SD cifrada) | P1 |

### 2.1 Medios: avatares, stickers, previews (protocolos reales)

Avatares de perfil (propios y de contactos)
- Hoy: el avatar se pide a `cdn.signal.org` con la ruta del JSON del perfil y se descifra con AES-GCM (nonce 12 || ct || tag 16) con la profile key. [verificado: tresigma-core/src/engine.rs bg_start(), profile.rs gcm_open]
- Pista de por que "no cargan" (hipotesis a comprobar con diag, sin certeza): Signal-Desktop ya no da por hecho que el campo `avatar` sea una ruta CDN0: `getProfileAvatarUrl` acepta una URL completa o `cdnUrl0/<ruta>` ("expande una ruta CDN0 de REST v1 o clientes antiguos") y valida contra prefijos de cdn0, cdn2 y cdn3. [verificado: Desk ts/util/profileAvatarUrl.preload.ts] `profile::valid_avatar_path` rechaza cualquier cadena con `:` (una URL `https://...`) y el engine solo pide a `cdn.signal.org`. [verificado: tresigma-core/src/profile.rs valid_avatar_path, engine.rs bg_start] Si el servidor devuelve ya URL completa o otra CDN, el avatar se descarta y queda la inicial. [inferido]
- Otras causas ya vistas en el log: avatares WebP (no hay decoder en esta base; el codigo marca `av_failed` y deja el circulo con inicial). [verificado: engine.rs Bg::AvDec; decode.rs:77] La rama `feat/stickers-webp` anade WebP. [verificado: git log]
- Avatar propio: viene en `GET /v1/profile/{nuestro aci}/{version}` con nuestra profile key (ya sembrada desde el link). [verificado: engine.rs Engine::new] Tambien existe `AccountRecord.avatarUrlPath=4/avatarUrl=61` en Storage Service. [verificado: Stor.proto]
- Riesgo: descargar avatares de desconocidos revela nuestra IP al CDN de Signal (no al desconocido) y consume datos: limitar a contactos conocidos (ver solicitudes de mensaje).

Stickers (protocolo real)
- El mensaje ya lleva el sticker: `DataMessage.sticker=11 { packId(16 B), packKey(32 B), stickerId, data (AttachmentPointer, el propio sticker), emoji }`. [verificado: SS.proto message Sticker, campos 1-5] Para MOSTRAR un sticker recibido basta el `data` pointer por el pipeline de adjuntos normal (digest + descifrado), sin descargar el pack. [inferido de la presencia de `data`; Desktop `copyStickerToAttachments` guarda el adjunto: ts/types/Stickers.preload.ts]
- Descargar un pack entero (para "precargar siempre", elegir stickers, `SyncMessage.stickerPackOperation=10`): `GET <cdn0>/stickers/<packId en hex>/manifest.proto` y `/stickers/<packId>/full/<id>`; sin autenticacion; clave = HKDF-SHA256(ikm=packKey, salt=32 ceros, info="Sticker Pack", 64 B) y formato de adjunto v1 (AES-256-CBC + HMAC, IV delante) [verificado: Desk ts/Crypto.node.ts deriveStickerPackKey; ts/types/Stickers.preload.ts decryptSticker; And PushServiceSocket.java:153-154 `stickers/%s/manifest.proto`, `stickers/%s/full/%d`, limite 1 MiB al descargar]. El manifiesto es un protobuf `StickerPack` (cover, stickers[], titulo, autor).
- Formato del sticker: WebP estatico; animados son APNG/WebP animado [inferido]. En 3DS: solo primer fotograma (como ya plantea PLAN.md "GIF/stickers: primer fotograma"). [verificado: PLAN.md Fase 4]
- "Precargar siempre": viable solo para los stickers de mensajes recibidos (cola de miniaturas, tope por tamano). Un pack completo son hasta ~200 stickers por pack [inferido; Desk define MAX_STICKERS_PER_PACK]: no precargar packs enteros en la Old 3DS sin un tope de bytes y una cache LRU cifrada.
- Riesgo: WebP/APNG es superficie de ataque de parsers (CVE-2023-4863 en libwebp [inferido, memoria]); la rama usa `image-webp` (Rust) con reservas acotadas. [verificado: git log feat/stickers-webp 7d47919]

Vista previa de fotos al abrir un chat (no "ancho x alto")
- Hay DOS fuentes legitimas: (a) `AttachmentPointer.blurHash=12` (cadena de ~30 caracteres, decodifica a una imagen difusa de pocos pixeles sin red y casi sin CPU) y `width/height` para reservar sitio [verificado: SS.proto message AttachmentPointer]; el `.proto` del repo NO declara `blurHash` ni `caption` (anadirlos es un cambio de 2 lineas) [verificado: tresigma-core/proto/Messaging.proto]; (b) una miniatura real, que EXIGE descargar el blob cifrado completo: el CDN no sirve una variante pequena de un adjunto normal. [inferido; `AttachmentPointer.thumbnail=5` es un campo `bytes` heredado que los clientes actuales no suelen rellenar]
- Coste medido de (b): foto de 4 MP (1.5 MB) ~3.6 s en la Old 3DS real (1.8 s descifrado + 1.7 s decodificar); el descifrado en software domina. [verificado: docs/hw-results/README.md]
- Politica propuesta: al abrir el chat, para cada foto SIN miniatura en cache: (1) pintar el blurhash al instante; (2) descargar en segundo plano de una en una solo si `size <= 400 KB` (configurable), decodificar a 64x64 y guardar SOLO la miniatura en `EncStorage` (el blob no se guarda); (3) el resto: tocar para abrir (ya existe). Las miniaturas deben borrarse con los mensajes efimeros/borrados.
- Riesgo: cada descarga automatica revela la IP y la hora de lectura al CDN de Signal: aplicar solo a contactos conocidos y respetar `Configuration`/"auto-download" del telefono si existe [inferido].

### 2.2 Sellado (sealed sender) al enviar: impacto de privacidad de NO hacerlo

Hoy: todos los envios 1:1 son identificados: `PUT /v1/messages/{aci}` por el websocket autenticado, sin cabecera `Unidentified-Access-Key`. [verificado: send.rs cabecera; engine.rs deliver(); docs/linking-protocol.md seccion 3 punto 6 "MVP: send identified"]

Consecuencias (el contenido sigue cifrado extremo a extremo en ambos casos):
- El servicio ve, por cada mensaje, REMITENTE (nuestro ACI autenticado) + DESTINATARIO + hora + tamano. Con sealed sender el servidor ve el destinatario y la IP pero no recibe el ACI del remitente en el cuerpo ni en la autenticacion de esa peticion. [inferido: modelo de amenazas publico de sealed sender; sin comprobar contra el servidor]
- Sigue habiendo correlacion posible por IP/tiempo con el websocket autenticado abierto: sealed sender reduce metadatos, no los elimina. [inferido]
- El receptor igual aprende quien envia (va dentro del cifrado con el certificado). Con certificado que incluya E164 el receptor ve nuestro telefono: pedir `includeE164=false` salvo que el usuario comparta su numero (`phoneNumberSharingMode`). [parametro verificado en And CertificateApi.kt; comportamiento inferido]
- Los recibos de entrega/lectura, y mensajes de sincronizacion a nuestros propios dispositivos, tambien: los de sync NO se sellan nunca (van autenticados a nuestro propio ACI). [verificado: docs/linking-protocol.md seccion 3 punto 5]
- Condicion de uso: necesitamos la profile key del destinatario (clave de acceso) o que el destinatario tenga "acceso sin restriccion" (clave de acceso de 16 ceros) [verificado: Desk WebAPI.preload.ts:495 `ZERO_ACCESS_KEY`]. Sin la clave -> envio identificado (como hoy). Si el servidor responde 401 por clave de acceso incorrecta, recaer en identificado y borrar/refrescar la profile key. [inferido]

Diseno minimo: `deliver()` intenta primero sellado si `Contact.key` existe: `access_key = ProfileKey::derive_access_key()` (en el vendor: AES-ECB de un bloque, trivial) [verificado: profile_key.rs:67-85], certificado cacheado en `EncStorage` con su caducidad, `sealed_sender_encrypt` por dispositivo, `PUT` sin `Authorization` (o con la cabecera de acceso) -- ESTO ultimo cambia la forma del canal: el websocket autenticado lo usa Desktop mediante una peticion HTTP anonima aparte [inferido: Desk `unauthenticated`/`accessKey` en WebAPI.preload.ts:489-520]: hay que decidir si el `PUT` sellado va por el socket autenticado con header `Unidentified-Access-Key` (el servidor puede aceptarlo pero entonces la peticion sigue ligada al socket autenticado y se pierde el beneficio) o por una conexion TLS no autenticada separada (coste: segunda conexion; el engine ya tiene una segunda conexion TLS efimera para CDN). Esta duda es la mas importante a resolver antes de implementar [inferido]; solo se resuelve con el servidor real o leyendo Signal-Android `SignalServiceMessageSender`/`UnidentifiedAccess`.

Veredicto: vale la pena (P1, 3 dias + una prueba en hardware real), pero no antes de P0. Hasta entonces el cliente es "peor en metadatos" que Signal oficial y debe decirlo en su README de producto.

---

## 3. Storage Service a fondo

### 3.1 Que es y como lo usa un dispositivo vinculado
El Storage Service guarda un manifiesto y registros cifrados con una clave que solo conocen los dispositivos de la cuenta. Signal-Desktop (dispositivo vinculado) lo usa para contactos (con profile keys y nombres), grupos (master keys) y ajustes de cuenta. [verificado: Desk ts/textsecure/WebAPI.preload.ts:857-872 `storageToken/storageManifest/storageRead`; Stor.proto]

### 3.2 Como obtiene la clave un dispositivo vinculado
1. Al vincular: `ProvisionMessage.accountEntropyPool=15` (64 caracteres `[0-9a-z]`); `masterKey=13` esta reservado/obsoleto. [verificado: tresigma-core/proto/Provisioning.proto:41-43; vendor/libsignal/rust/account-keys/src/lib.rs AccountEntropyPool LENGTH=64, ALPHABET]
2. Despues: `SyncMessage.keys=13 { accountEntropyPool=3, master=2 (obsoleto), mediaRootBackupKey=4 }` (el campo `storageService=1` esta reservado: ya NO se envia una clave de storage suelta). [verificado: SS.proto message Keys y oneof `keys = 13`]
3. Para pedirla: `SyncMessage.Request{type=KEYS(5)}`; el telefono responde con `SyncMessage.Keys`. [verificado: tresigma-core/proto/Messaging.proto ya declara `KEYS = 5`; And SyncMessageProcessor.kt / MultiDeviceSyncRequestJob.kt tratan `Request.Type.KEYS` -- la respuesta exacta del telefono es inferida] Desktop guarda `accountEntropyPool` y `masterKey` en su almacen local. [verificado: Desk ts/background.preload.ts onKeysSync() lineas 3814-3860]
4. Consecuencia: el AEP COMPLETO viaja siempre a todo dispositivo vinculado (en el link y en cada `Keys`); no existe una forma de recibir "solo la clave de storage". Hoy la 3DS ya recibe el AEP en el `ProvisionMessage` y lo descarta; ignora `SyncMessage.Keys` ("other sync message"). [verificado: flow.rs Account sin AEP; receive.rs ultimo `Err`]

### 3.3 Derivacion de claves (todo verificado en codigo)
```
AEP (64 chars)
  |  HKDF-SHA256(sin sal, info="20240801_SIGNAL_SVR_MASTER_KEY")  -> SvrKey / "master key" (32 B)
  |      |  HMAC-SHA256(SvrKey, "Storage Service Encryption")      -> storageKey (32 B)
  |      |  HMAC-SHA256(SvrKey, "Registration Lock")               -> token de bloqueo de registro
  |      |  HMAC-SHA256(SvrKey, "Registration Recovery")           -> recuperacion de cuenta
  |  HKDF-SHA256(sin sal, info="20240801_SIGNAL_BACKUP_KEY")       -> BackupKey (directamente del AEP, NO de SvrKey)
storageKey
  |  manifestKey(version) = HMAC-SHA256(storageKey, "Manifest_" + version)
  |  itemKey(rawId)        = HMAC-SHA256(storageKey, "Item_" + base64_con_relleno(rawId))     (sin recordIkm)
  |  itemKey(rawId)        = HKDF-SHA256(ikm=recordIkm, info="20240801_SIGNAL_STORAGE_SERVICE_ITEM_" + rawId, 32 B)  (con recordIkm)
```
Fuentes: [verificado: vendor/libsignal/rust/account-keys/src/lib.rs:45-50,95-110 y backup.rs:47-50; Desk ts/Crypto.node.ts:225-267; And core/util-jvm/.../StorageKey.kt (`Manifest_$version`, `Item_`+base64) y RecordIkm.kt (`20240801_SIGNAL_STORAGE_SERVICE_ITEM_`)]. `recordIkm` es `ManifestRecord.recordIkm=4`, 32 B aleatorios, viaja DENTRO del manifiesto cifrado con `manifestKey`, asi que `storageKey` basta. [verificado: Stor.proto ManifestRecord; And StorageServiceService.kt:280-289]

Propiedad clave para el diseno de minimo privilegio: `storageKey` sale de `SvrKey` por HMAC, que es unidireccional: de `storageKey` NO se puede recuperar `SvrKey`, ni el token de bloqueo de registro, ni la BackupKey (que sale del AEP por otra rama). [verificado: lib.rs derive() es HMAC; backup.rs usa el AEP directamente]

### 3.4 Endpoints y cifrado de registros
- Credenciales: `GET /v1/storage/auth` al servicio de chat (autenticado, p. ej. por el websocket que ya tenemos) -> usuario/clave Basic para el host de storage. [verificado: Desk WebAPI.preload.ts:857 `storageToken: 'v1/storage/auth'`, `getStorageCredentials()` con esquema `StorageServiceCredentials`]
- Host de storage (distinto del de chat): `GET /v1/storage/manifest` (404/sin manifiesto si no hay), `GET /v1/storage/manifest/version/{v}` (para saber si cambio), `PUT /v1/storage/read` (OJO: es PUT con cuerpo `ReadOperation`), `PUT /v1/storage` para escribir. [verificado: And PushServiceSocket.java:466-484; Desk WebAPI.preload.ts:870-872] Nuestro cliente NO debe implementar escritura (solo lectura): un dispositivo vinculado que escribe puede corromper el manifiesto de la cuenta.
- TLS: la Fase 0 ya verifico TLS 1.2 con la CA privada de Signal contra `chat`, `storage` y `cdn`. [verificado: PLAN.md "Resultados Fase 0, 0b"]
- Cifrado de manifiesto y registros: AES-256-GCM, formato `IV(12) || ciphertext || tag(16)`, sin AAD. [verificado: And SignalStorageCipher.kt]. El manifiesto en claro es `ManifestRecord{version=1, identifiers=2 (raw 16 B + type), sourceDevice=3, recordIkm=4}`; `StorageManifest{version=1, value=2}`. [verificado: Stor.proto]
- Lectura por lotes: `ReadOperation{readKey=1 (repeated bytes)}` -> `StorageItems{items=1 (StorageItem{key=1, value=2})}`; Android lee de 1000 en 1000 (`STORAGE_READ_MAX_ITEMS`). [verificado: Stor.proto; And StorageServiceService.kt:44]
- Tipos de identificador: CONTACT=1, GROUPV1=2, GROUPV2=3, ACCOUNT=4, STORY_DISTRIBUTION_LIST=5, STICKER_PACK=6, CALL_LINK=7, CHAT_FOLDER=8, NOTIFICATION_PROFILE=9... [verificado: Stor.proto]. Solo hacen falta CONTACT (1), ACCOUNT (4) y GROUPV2 (3).

### 3.5 Registros que importan
- `ContactRecord`: aci=1 (string; hay `aciBinary=25`), e164=2, profileKey=3, identityKey=4, identityState=5 (DEFAULT/VERIFIED/UNVERIFIED), givenName=6, familyName=7 (nombre de perfil), username=8, blocked=9, whitelisted=10, archived=11, markedUnread=12, mutedUntilTimestamp=13, hidden=20, systemGivenName=17/systemFamilyName=18 (agenda), nickname=22, note=23, unregisteredAtTimestamp=16. [verificado: Stor.proto ContactRecord]
- `GroupV2Record`: masterKey=1, blocked=2, whitelisted=3, archived=4, mutedUntilTimestamp=6. [verificado: Stor.proto] Las master keys de grupos tambien llegan en cada `DataMessage.groupV2.masterKey` [verificado: Messaging.proto GroupContextV2], asi que NO hacen falta del Storage Service para RECIBIR; los nombres/miembros de grupo requieren ademas `groups.signal.org` (otra pila, ver tabla).
- `AccountRecord`: profileKey=1, givenName=2, familyName=3, avatarUrlPath=4, readReceipts=6, typingIndicators=8, linkPreviews=11, phoneNumberSharingMode=12, pinnedConversations=14, universalExpireTimer=17, **payments=16 {enabled, entropy}** (clave de pagos), subscriberId=21, username=33/usernameLink=35. [verificado: Stor.proto AccountRecord]

### 3.6 Tamano real frente al heap de la Old 3DS (estimado)
- Manifiesto: cada `Identifier` ~ 2 (tag/len) + 16 (raw) + 2 (type) ~ 20-22 B -> 1000 contactos + 200 grupos ~ 26 KB, ~30 KB cifrado. [inferido por tamanos de campo]
- Registros: ContactRecord ~ 150-400 B con aci, e164, profileKey (32), identityKey (33), nombres; +28 B de IV/tag. 1000 contactos ~ 250-400 KB en total. [inferido]
- La 3DS ya mide `MAX_SESSION_BYTES = 192 KiB` por registro de sesion y ha medido picos de heap de ~1.4 MB por pico de Argon2 4 MiB transitorio; el Old 3DS tiene ~64 MB de app. [verificado: store.rs:20; docs/encrypted-storage.md; PLAN.md "~64 MB usables"]
- Estrategia: no cargar todo. Descargar el manifiesto (30 KB), filtrar los IDs de tipo 1/3/4 (no historias, packs, enlaces de llamada), leer en lotes de 50-100 claves (~20-40 KB por respuesta), descifrar cada item en un buffer reutilizado, decodificar con una variante RECORTADA del proto (solo los campos que usamos: prost ignora y no retiene campos desconocidos, esto deja fuera `payments.entropy` y `subscriberId` del heap) y proyectar al `Contact` existente. Pico de heap < ~300 KB por lote [inferido].
- CPU: AES-GCM medido 61/182 us para 60/240 B en Old 3DS real (~1.3 MB/s) [verificado: docs/hw-results/README.md], asi que ~400 KB -> ~0.3 s de AES; HKDF por item (si `recordIkm`) ~4 HMAC-SHA256 por item: ~0.1-0.5 s en total [inferido]. Dominara la red (TLS + 10-20 viajes). Orden de magnitud: 5-20 s por sincronizacion completa, ejecutable en segundo plano un lote por frame, como ya hacen `prof_step`/`bg_step`.

### 3.7 Seguridad: que significa tener el AEP/clave en una consola homebrew
- El AEP es de MUY alto valor: de el salen la clave de copias de seguridad, el token de bloqueo de registro, la clave de recuperacion de cuenta y la de Storage. [verificado: account-keys/src/lib.rs:61-110, backup.rs] Por eso un commit de hardening dejo de persistirlo y la auditoria lo marco como lo peor de `account.json` (S1). [verificado: docs/security-audit.md S1; flow.rs:30; git b0e6bc1]
- `storageKey` es menos peligrosa: no deriva nada mas (HMAC unidireccional), pero descifra TODA la agenda y el grafo social (nombres, E.164, profile keys, claves de identidad, miembros fijados, master keys de grupo, `payments.entropy`). Con las profile keys se pueden pedir perfiles y derivar claves de acceso de contactos; con las master keys de grupo, leer el estado de grupos si ademas se tienen credenciales de la cuenta (que el dispositivo ya posee). [inferido]
- Escribir en el servicio tambien exige `storageKey`: ladron del dispositivo con passphrase rota + password de cuenta (que ya esta en `account.json`) podria borrar o corromper el manifiesto remoto. [inferido]

### 3.8 Diseno de minimo privilegio propuesto
Nivel 0 (recomendado): NUNCA persistir el AEP ni la `storageKey`.
1. Obtener el AEP solo en RAM: del `ProvisionMessage` durante el enlace (ya llega) o de un `SyncMessage.Keys` en respuesta a nuestra `Request{KEYS}` lanzada solo cuando el usuario toca "Actualizar contactos". Tipo `Zeroizing<[u8; 64]>`, jamas en `Account`, jamas en logs (`diag` ya excluye claves). [verificado: engine.rs diag() comentario "no keys"]
2. Derivar: `svr = HKDF(AEP)` -> `storageKey = HMAC(svr, "Storage Service Encryption")` -> borrar el AEP y `svr` inmediatamente; mantener `storageKey` solo durante la sincronizacion; `zeroize` al terminar o bloquear (el mismo mecanismo `KeySlot` de `real.rs`/lock). Reutilizar las funciones del vendor `AccountEntropyPool`/`SvrKey` en `vendor/libsignal/rust/account-keys` en vez de reimplementar; tienen test de respuesta conocida (`derive_storage_service_key_known_answer`). [verificado: lib.rs:306-312]
3. Lo que SE persiste es una PROYECCION minima y por contacto, escrita con `EncStorage`: `aci, nombre mostrado, profileKey, identityKey+identityState, blocked, archived, muted`; NO e164 salvo que haga falta, NO `payments`, NO `subscriber*`, NO `note`, NO claves de grupo.
4. Los ficheros ya van cifrados con la clave de datos envuelta por la passphrase (Argon2id), asi que "envolver con la passphrase" se reduce a guardar via `EncStorage`, que ya es el camino de TODOS los ficheros salvo `keys`, `settings`, `unlock_fails`. [verificado: docs/encrypted-storage.md Format]

Nivel 1 (solo si el usuario lo pide): persistir `storageKey` (nunca el AEP) en un fichero `EncStorage` para poder refrescar sin el telefono. Coste: el adversario con SD + passphrase obtiene la agenda completa aunque no haya hablado con esos contactos. Riesgo marginal moderado dado que ya tiene identidad, password e historial; aun asi, no lo recomiendo por defecto.

Nunca: escritura al Storage Service; guardar `SvrKey`, AEP, `mediaRootBackupKey` ni `BackupKey`; deserializar `AccountRecord.payments`.

### 3.9 Veredicto honesto: vale la pena frente al actual "contacts sync + profile key"?
Hoy: nombres desde `Request{CONTACTS}` (depende de que el telefono responda; los commits recientes muestran reintentos cada 10 min, indicio de que a veces no responde) y profile keys solo de quien nos escribe. [verificado: engine.rs request_contacts(); `git log` 40b935a, abafb7e]

Storage Service aporta:
- Funciona sin que el telefono este activo/responda (solo si guardamos `storageKey`, Nivel 1, o si obtuvimos el AEP al vincular).
- Profile keys de TODOS los contactos antes de que escriban (avatares y nombres desde el primer mensaje) y bloqueados/archivados/silenciados/fijados.
- `identityKey`/`identityState` por contacto: semilla de confianza independiente del servidor de mensajes (seccion 4), una mejora real de seguridad frente a TOFU puro. [inferido: el campo existe en Stor.proto; que se rellene para todos los contactos es una suposicion]

Cuesta: 8-10 dias, una nueva superficie (credenciales de storage, parser de registros, host extra), el riesgo de la seccion 3.7 y una dependencia de un servicio que Signal cambia con frecuencia (`recordIkm`, `avatarUrl`, nuevos tipos). [inferido]

Recomendacion: P2. NO hacerlo antes de P0/P1. Antes de decidir, confirmar en hardware si la respuesta `CONTACTS` del telefono llega de verdad (el contador `contacts named=` del `diag`). Si el telefono responde, la mejora marginal es pequena y el riesgo no se justifica. Si no responde nunca, implementar Nivel 0 primero (con refresco manual via `Request{KEYS}`). Para `identityKey` como semilla, es la unica razon de seguridad fuerte, y se puede acotar a leer SOLO ContactRecord.

---

## 4. Cambio de clave y numeros de seguridad: hoy frente a Signal

### 4.1 Hoy
- `IdentityFiles::is_trusted_identity` devuelve `true` si no hay identidad guardada o es igual; ignora `Direction`. `save_identity` solo escribe `rid/<aci>.<dev>` (una identidad POR DISPOSITIVO) y devuelve `IdentityChange`. No hay estado de verificacion, ni aviso. [verificado: tresigma-core/src/store.rs:128-143]
- Recepcion: un `PreKeySignalMessage` o sealed sender de un contacto con clave nueva (reinstalacion, telefono nuevo) hace que libsignal devuelva `UntrustedIdentity`; `handle_frame` lo trata como `Event::Undecryptable`, ACK 200 y el mensaje se pierde sin dejar rastro en la UI. [verificado: receive.rs handle_frame, rama `Err(e) => done(Event::Undecryptable(...))`; docs/security-audit.md S4]
- Envio: `process_prekey_bundle` con clave distinta falla (`UntrustedIdentity`) y el envio devuelve error; el contacto queda inenviable para siempre salvo borrar `rid/...` a mano. [verificado: send.rs process_bundles comentario; security-audit.md:141]
- libsignal trae `fingerprint.rs` (numeros de seguridad) pero no se usa. [verificado: vendor/libsignal/rust/protocol/src/fingerprint.rs; auditoria S4]

### 4.2 Signal-Android (referencia)
`isTrustedIdentity`: para la propia cuenta compara con la clave local; para `RECEIVING` devuelve SIEMPRE true; para `SENDING` falla si la clave no coincide, si el estado es UNVERIFIED o si hace falta aprobacion no bloqueante (cambio reciente y no aprobado). [verificado: And SignalBaseIdentityKeyStore.java:129-148 y 238-266] Es decir, nunca pierde mensajes entrantes por un cambio de clave: acepta, guarda la nueva identidad y avisa en el hilo ("el numero de seguridad ha cambiado"). Enviar a un contacto verificado exige aprobacion. [verificado mismo fichero; el aviso en la UI es inferido]

### 4.3 Diseno que no baja la seguridad
Estado por ACI (no por dispositivo), fichero `trust/<aci>` en `EncStorage`: `{ key (33 B), state: First|Changed|Approved|Verified, since_ts, prev_key_hash }`.
- `Direction::Receiving`: devolver `true` siempre (como Android; la mensaje se autentica con la clave nueva y rechazarlo solo da denegacion de servicio selectiva). Si la clave difiere: guardar la nueva en `trust/<aci>` con `state=Changed`, conservar el hash de la anterior, anadir una linea de sistema en el hilo ("Numero de seguridad cambiado") y NO enviar recibos de lectura a ese contacto hasta aprobar. Esto corrige la perdida de mensajes (P0 de correctitud).
- `Direction::Sending`: bloquear si `state=Changed` (mas estricto que Android, que solo bloquea unos segundos tras el cambio) o `Verified` con clave distinta; el usuario ve el aviso y elige "Aprobar (enviar)" o "Verificar numeros". Aprobar = `state=Approved` y `save_identity`. Sin aprobacion, el mensaje saliente queda en cola con estado "clave cambiada" en lugar de un error opaco.
- Verificacion: pantalla con los 60 digitos de `Fingerprint::new(version 2, iterations 5200, local_aci_bytes, nuestra_identidad, remote_aci_bytes, clave_remota).display_string()` para comparar visualmente con el movil del contacto; al confirmar `state=Verified` (y opcionalmente enviar `SyncMessage.verified=7` a nuestros otros dispositivos, que el telefono recibe). [verificado: fingerprint.rs:196-213 firma; constantes de version/iteraciones: And/Desk, inferidas] No hay escaneo de QR (camara 0,3 MP) [verificado: PLAN.md Fase 4 "camara 3DS de 0,3 MP"].
- Semilla independiente (opcional, ligada a seccion 3): `ContactRecord.identityKey/identityState` rellena `trust/<aci>` para los contactos existentes: cierra la ventana TOFU del primer contacto en la 3DS.
- Migracion: leer los `rid/<aci>.<dev>` existentes para sembrar `trust/<aci>` (TOFU conservado). Mantener `rid/*` porque libsignal los consulta por direccion.

Riesgos: (1) aceptar en recepcion ya es lo que hace Signal; el aviso visible es la defensa. (2) si la UI no muestra el aviso, el cambio pasa inadvertido: hay que probar la linea de sistema en el sim. (3) un servidor malicioso puede forzar "Changed" (sustituir bundle): el diseno lo convierte en un aviso visible y un bloqueo de envio, no en aceptacion silenciosa.

---

## 5. Hoja de ruta con dependencias, pruebas offline y lo que solo el usuario puede verificar

### 5.1 Orden propuesto
Bloque A (correctitud; no depende de nada nuevo en red). Cada paso lleva pruebas en `tresigma-core` con el servidor simulado.

A1. Estado de confianza y cambio de clave (4.3). Dependencias: ninguna. 3 dias.
A2. Configuracion de recibos desde el telefono: leer `ProvisionMessage.readReceipts` al vincular (persistir un bit) y `SyncMessage.configuration`; mapear a `rcpt_read`/typing. Dependencias: ninguna; reutiliza `settings`/`EncStorage`. 1 dia.
A3. Mensajes efimeros: nuevo registro con caducidad (usar flags bit 7 = "tiene caducidad", ver abajo), `expireTimer` en recibir y en los `send::*_content`, linea de sistema de actualizacion de temporizador, borrado al caducar. Dependencias: ninguna. 4-5 dias.
A4. Borrado para todos (recibir) y edicion (recibir): clave de busqueda `(autor, ts)`; dependen de A3 solo en que comparten el nuevo formato de registro. 3.5 dias.
A5. Solicitudes de mensaje + bloqueo: "hilo conocido" (tiene saliente o esta en `cn`/Storage) antes de enviar recibos o pedir perfiles; `Request{BLOCKED}`. Depende de A2 (misma maquinaria de sync). 3 dias.
A6. View-once. Depende de A3 (borrado de puntero). 1.5 dias.

Bloque B (medios y metadatos).
B1. Sealed sender al enviar (2.2). Depende de que la profile key este (ya se aprende) y de resolver el canal sin autenticar. 3 dias + hardware.
B2. Avatares: aceptar URL completa/`cdn2`/`cdn3` con lista blanca de prefijos y WebP (ya en la rama); diag detallado de por que se rechaza. 1-2 dias. Depende de integrar `feat/stickers-webp`.
B3. Stickers recibidos (`DataMessage.sticker`) con puntero + cache de miniaturas acotada; integrar la rama. 2-3 dias.
B4. Vista previa de fotos: `blurHash` + miniaturas pequenas bajo demanda. 2-3 dias.

Bloque C (opcional, tras medir en la consola real).
C1. Storage Service Nivel 0 (solo contactos/identidad). 8-10 dias.
C2. Citas, reacciones, menciones, previews (solo recibir). 6-8 dias.
C3. Escritura/typing, grupos completos, llamadas con audio.

### 5.2 Diseno del registro para A3/A4 sin romper el formato existente
El registro tiene `flags u8` con bits 0-6 usados y bit 7 libre. [verificado: store.rs flags layout] Propuesta: bit 7 = "sigue un trailer de 16 B `expire_ms u32 | start_ms u64 | reservado`". Los registros antiguos se leen igual (sin bit 7). Test existente `receipt_bits_are_independent_and_old_records_still_load` es el patron a imitar. [verificado: tresigma-core/src/receive.rs tests] Caducidad: al abrir el hilo, al desbloquear, y cada ~30 s en el bucle de UI; `MessageDb::purge_expired(now)` reescribe el fichero de hilo (ya se reescribe entero en cada `append`). El borrado seguro en FAT es "mejor esfuerzo"; el cifrado en reposo es la defensa real, ya que los clusters viejos estan cifrados con la clave de datos. [verificado: docs/encrypted-storage.md "Secure delete is best effort"] Hay que borrar tambien miniaturas y punteros asociados.

Reglas semanticas (Signal): el temporizador de un mensaje ENTRANTE empieza al leerlo (no al recibirlo); el de uno SALIENTE al enviarlo/entregarlo; para mensajes de otros dispositivos propios usar `Sent.expirationStartTimestamp`. [inferido; confirmar en And/Desk `expirationStartTimestamp` uso]. Un mensaje no leido nunca expira: es el comportamiento de Signal; se documenta.

### 5.3 Pruebas aceptables SIN hardware (servidor simulado: `sim_net.rs`, `e2e.rs`)
- A1: un contacto simulado (Bob) reinstala (nueva identidad): su `PreKeySignalMessage` se acepta, queda linea de sistema, `trust=Changed`; envio a Bob con `Changed` queda bloqueado; tras "aprobar" el envio sale y Bob lo descifra; con `Verified` previo y clave distinta, el envio sigue bloqueado hasta aprobar. Semilla desde `rid/*` correcta. Camino malo: servidor que entrega un bundle con otra clave -> bloqueo, no aceptacion.
- A2: `ProvisionMessage{read_receipts=false}` en `sim.rs` -> el engine no emite `ReceiptMessage{READ}` al abrir un hilo (`mark_read`), y un `SyncMessage.configuration` posterior lo vuelve a activar.
- A3: Bob envia `expireTimer=5s` + `flags=EXPIRATION_TIMER_UPDATE`; (a) el mensaje se guarda con caducidad, (b) tras leerlo y avanzar el reloj simulado, `purge_expired` lo elimina del fichero y `threads()` ya no lo muestra, (c) nuestros mensajes salientes a ese hilo llevan `expireTimer` y el transcript `Sent` lleva `expirationStartTimestamp`, (d) un mensaje sin leer no expira, (e) registros antiguos se siguen cargando.
- A4: Bob manda `delete{targetSentTimestamp}`: se elimina; un tercero (otro ACI) con el mismo ts NO puede borrar; edicion: solo se aplica si el autor coincide; edicion de un mensaje inexistente se ignora sin panico.
- A5: remitente desconocido: no sale `ReceiptMessage` ni `GET /v1/profile/...`; tras responder nosotros (hilo con saliente) ya si; `SyncMessage.blocked` con el ACI de Bob: sus mensajes se descartan y no hay recibos.
- A6: `isViewOnce`: tras abrir, el puntero desaparece del registro.
- B1: bundle de prueba con la profile key del destinatario: el `PUT` sellado lo descifra el peer simulado con `sealed_sender_decrypt`; con clave de acceso mala el sim responde 401 y el engine recae en identificado; sync a propios dispositivos nunca sellado; certificado cacheado y renovado al caducar (reloj simulado).
- B2: perfil con `avatar` = URL completa en cdn2/cdn3: se descarga; URL de otro host: rechazada y registrada en `diag`.
- B3/B4: sticker/foto con blurhash: placeholder inmediato; foto >400 KB no se descarga sola; miniatura persistida cifrada y borrada con el mensaje efimero.
- C1 (si se hace): servidor simulado de `/v1/storage/*` con un manifiesto de 1000 contactos; comprobar pico de heap (el e2e ya mide con un allocator contador: `peak_heap_estimates`), que `payments.entropy` nunca queda en memoria (comprobar con un test que el tipo recortado no tiene el campo), que el AEP/`storageKey` no aparecen en ningun fichero del `MemStorage` al terminar (busqueda de bytes) y que el bloqueo los borra. [verificado: patron de medicion de heap en tresigma-core/src/e2e.rs:13-52]
- Siempre: fuzz de los nuevos parsers (`tresigma-core/fuzz` existe). [verificado: ls tresigma-core]

### 5.4 Lo que SOLO el usuario puede comprobar (hardware real + cuenta real)
- Que `GET /v1/profile/...` devuelva hoy `avatar` como ruta CDN0, URL completa o cdn2/cdn3 (determina B2).
- Que el telefono responda de verdad a `Request{CONTACTS}`, `Request{BLOCKED}`, `Request{CONFIGURATION}` y `Request{KEYS}` (y con que latencia).
- Que el servidor acepte `PUT /v1/messages/{aci}` sellado por el socket autenticado o exija una conexion anonima aparte; que el certificado `GET /v1/certificate/delivery` se obtenga con la cuenta vinculada sin pedir E164.
- Que los mensajes efimeros enviados desde un movil real se borren en la 3DS al leer, y que los enviados desde la 3DS se borren en el movil del interlocutor.
- Que el cambio de clave real (reinstalar Signal en un segundo movil) produzca el aviso, no pierda mensajes y permita aprobar/verificar; que los 60 digitos coincidan con los del movil (`Fingerprint` version/iteraciones correctos).
- Tiempos reales: miniaturas de foto de 400 KB, WebP, Storage Service completo (CPU/red en WiFi 802.11g), consumo de bateria con sincronizaciones periodicas.
- El avatar y los stickers reales (que `data` del sticker llegue con `contentType` webp y que el digest cuadre).

### 5.5 Riesgos transversales (para decidir antes de comercializar)
- Cualquier funcion nueva que parsee contenido remoto (quote, preview, sticker, bodyRanges) debe llevar tope de tamano y prueba hostil; seguir el patron de `MAX_BODY`, `MAX_POINTER`. [verificado: store.rs:21-23]
- Mientras el envio no sea sealed, el producto filtra metadatos de remitente al servicio; ademas ya hay un riesgo de hora del sistema en la validacion del certificado de remitente (reloj RTC de la 3DS). [verificado: docs/security-audit.md S3c; receive.rs `now`]
- No se ha medido en hardware ninguna de las estimaciones de esta lista; la unica referencia fiable es `docs/hw-results/README.md`.

---

## 6. Bloque A implementado (rama `feat/correctness-a`) y correcciones a este documento

Numeracion de la tarea: A1 cambio de clave, A2 mensajes efimeros, A3 ajustes de recibos (en la hoja de ruta de 5.1 las letras A2/A3 estan intercambiadas).

Correcciones a lo escrito arriba:
- 5.2 (y A3 de 5.1) afirmaba que el bit 7 de `flags` estaba libre. No lo esta: en master es "remitente de grupo" (16 B). Los 8 bits estan ocupados; el trailer de caducidad (`timer u32 | start u64`) se anuncia con el bit 31 del campo `len` (los cuerpos se recortan a 8 KiB, ningun registro antiguo lo tiene). [verificado: store.rs `MessageDb`, test `expiry_trailer_roundtrips_beside_every_flag_and_old_records_load_unchanged`]
- 4.3 proponia estado `Changed` que bloquea el envio; se mantiene, pero la clave nueva se guarda como *pendiente* y la aprobada sigue siendo la vieja hasta pulsar Aprobar (por eso tambien funciona cuando el cambio se ve primero en un bundle de prekeys). Estado por ACI en `trust/<aci>`; `rid/*` intacto. Aprobar borra la marca "verificado".
- Los 60 digitos: `Fingerprint::new(2, 5200, ACI 16 bytes crudos, ...)` [verificado: Signal-Android `VerifyDisplayScreenViewModel.kt`: `NumericFingerprintGenerator(5200)`, `version = 2`, `requireAci().toByteArray()`]. La version solo afecta al codigo QR, no a los digitos [verificado: vendor/libsignal fingerprint.rs]. Nota: ~10 400 rondas SHA-512; la estimacion "decenas de ms" de la tabla 2 NO esta medida en la 3DS (en Azahar tarda del orden de 0,2 s de reloj).
- La regla de version del temporizador se tomo de Signal-Desktop `updateExpirationTimer` (version 0 o menor que la local se ignora; igual o mayor gana) [verificado: ts/models/conversations.preload.ts]. Los numeros de campo (`expireTimerVersion=23`, `Sent.expirationStartTimestamp=4`, `Configuration` 1/2/3/6, `SyncMessage.configuration=9`, `blocked=6`) se comprobaron contra `protos/SignalService.proto` de Signal-Desktop.
- `settings` NO esta cifrado a proposito (`crypt::PLAIN`): `receipts.*` si se leen en el dispositivo real. Los ajustes sincronizados del telefono van a `cfg` (cifrado).

Regla de recibos (A3): precedencia de `receipts.read` = linea `settings` del usuario > ultimo `Configuration` del telefono (`cfg`) > `ProvisionMessage.readReceipts` (guardado en `account.json`, `None` = activado) > activado. Ni recibos de entrega ni de lectura a un remitente bloqueado (`blocked`, de `SyncMessage.Blocked`), ni a uno cuya clave cambio sin aprobar, ni a uno "no aceptado": ni esta en la lista de contactos del telefono (`cn`) ni hemos escrito nunca en ese hilo. Signal-Android aplica esa puerta (`isMessageRequestAccepted` + no bloqueado) a los recibos de LECTURA (`SendReadReceiptJob`); a los de entrega no (`SendDeliveryReceiptJob` no la tiene): aqui se aplica a ambos para que un desconocido no sepa que el numero esta en linea. Riesgo: hasta que el telefono conteste a la peticion de contactos solo cuentan los hilos en los que ya hemos escrito. `receipts.delivery=false` apaga los de entrega.

No hecho: poner el temporizador desde la 3DS, linea de sistema "temporizador cambiado" / "numero de seguridad cambiado" en el hilo (el aviso es un banner derivado del estado), `SyncMessage.verified` hacia el telefono, el estado de verificacion de miembros de grupos, borrado seguro de clusters FAT (mejor esfuerzo, ver encrypted-storage.md).
