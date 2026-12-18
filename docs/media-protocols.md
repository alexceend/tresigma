# Protocolos de medios de Signal: fotos de perfil, stickers y vistas previas (investigacion)

Estado: investigacion, SOLO documentacion. No se ha cambiado codigo ni se ha enviado ningun trafico a Signal (ni a endpoints autenticados ni a los CDN); todo se ha leido de codigo publico el 2026-12-18. Base: `master` en `3caa485` (incluye `feat/groups` y `docs/feature-parity.md`). Las ramas `feat/stickers-webp` (`5c78df9`) se han LEIDO, no ejecutado.

Etiquetas (cada afirmacion lleva una):
- `[verificado en codigo/fuente: X]`: leido en el fichero/URL X. Abreviaturas de fuentes (todas `main`, leidas el 2026-12-18):
  - `And:` = https://github.com/signalapp/Signal-Android/blob/main/ + ruta (p. ej. `And:lib/libsignal-service/src/main/protowire/SignalService.proto`).
  - `Srv:` = https://github.com/signalapp/Signal-Server/blob/main/service/src/main/java/org/whispersystems/textsecuregcm/ + ruta.
  - `iOS:` = https://github.com/signalapp/Signal-iOS/blob/main/ + ruta. `Desk:` = https://github.com/signalapp/Signal-Desktop/blob/main/ + ruta.
  - `LS:` = `vendor/libsignal/` (copia local de libsignal; en el worktree es un enlace simbolico no versionado a `/home/alex/Proyectos/signal-3ds/vendor`).
  - Rutas sin prefijo = este repositorio.
- `[inferido]`: deduccion, estimacion o memoria NO comprobada contra el servidor real ni en hardware. Las cifras de CPU/heap son estimaciones salvo que citen `docs/hw-results/README.md` (una sola Old 3DS, una sola ejecucion).

Lo que NO se ha podido comprobar: el comportamiento del servidor y de los CDN de produccion (no se ha contactado), ninguna cifra de la 3DS salvo las del README de mediciones, y que el `main` de hoy sea lo que ejecutan las apps publicadas (hay codigo de "Profiles v2" que parece aun sin desplegar, ver A.4).

---

## 0. Resumen (lo que cambia el diagnostico)

1. **Ruta del avatar.** En la API REST v1 el campo JSON `avatar` es SIEMPRE `profiles/` + Base64-URL CON relleno de 16 bytes aleatorios: 22 caracteres + `==`, en el CDN 0 (`https://cdn.signal.org/<ruta>`). [verificado en codigo/fuente: Srv:util/ProfileHelper.java `generateAvatarObjectName`, `getCurrentAvatar` filtra `startsWith("profiles/")`] La URL completa y los CDN 2/3 solo aparecen en el camino gRPC "v2" y en el almacenamiento local de los clientes. [verificado en codigo/fuente: And:app/src/main/java/org/thoughtcrime/securesms/profiles/ProfileAvatarUrl.kt ("the service and older clients still speak in CDN0-relative paths"); LS:rust/net/chat/src/grpc/profiles/profile_utils.rs `cdn0_config`] Esto REEMPLAZA la hipotesis de URL completa/otra CDN de `docs/feature-parity.md` 2.1 (que no tenia la fuente del servidor). El `=` que `valid_avatar_path` rechazaba ya esta corregido (`20221c9`), pero ver el punto 3.
2. **Candidata n.o 1 a "no salen las fotos": el tope de 512 KiB (`AV_CAP`).** iOS sube el avatar como JPEG de 1024x1024 con calidad 0.95 (hasta 5 000 000 B); Android como JPEG 1024x1024 calidad 80; el servidor admite 10 MiB. [verificado en codigo/fuente: iOS:SignalServiceKit/Profiles/OWSProfileManager.swift:16,49-63; And:app/src/main/java/org/thoughtcrime/securesms/avatar/AvatarRenderer.kt:129 + profiles/AvatarHelper.java:35; Srv:util/ProfileHelper.java `MAX_PROFILE_AVATAR_SIZE_BYTES = 10 MiB`] Un avatar de iPhone cercano a 0.3-0.7 MB es plausible; con `AV_CAP = 512 KiB` (tresigma-core/src/engine.rs:58) `Http::feed` devuelve "adjunto demasiado grande". [inferido: el tamano tipico de un JPEG 1024^2 q95 no esta medido]
3. **Un fallo se vuelve permanente.** `av_failed` (bit 2 del registro `pc/<aci>`) solo se borra si cambia la clave o la ruta; tras 3 fallos transitorios (o 1 "bad tag") el avatar no se vuelve a intentar JAMAS. Lo mismo con `fetched=true`: cualquier 200 (incluso con `name` nulo) o 404 cierra el perfil hasta que cambie la clave; otros estados (401/403/5xx) cierran tras 3 intentos. [verificado en codigo/fuente: tresigma-core/src/engine.rs `av_fail`, `bg_step`, `prof_step`, `learn_key`] Cualquier arreglo (tope, WebP) deja a los contactos ya marcados con la inicial salvo que se anada un reinicio unico (ver D.A).
4. **La clave de perfil de un contacto solo viene de el.** Fuentes posibles: sus propios `DataMessage.profileKey`, Storage Service (`ContactRecord.profileKey`) y estado de grupo. El contacts sync NO la lleva (`ContactDetails.profileKey` esta `reserved 6`). Android solo la adjunta si el destinatario es contacto del sistema o tiene "profile sharing"; nuestros mensajes a el no la provocan. [verificado en codigo/fuente: And:lib/libsignal-service/src/main/protowire/SignalService.proto `ContactDetails`; And:app/src/main/java/org/thoughtcrime/securesms/jobs/PushSendJob.kt:225-231] Respuesta a la pregunta del usuario ("me lo tiene que mandar el?"): si; y en cuanto el envie su primer mensaje seguro, Android activa profile sharing y la clave viaja en ese mensaje y en los siguientes. [verificado en codigo/fuente: And:app/src/main/java/org/thoughtcrime/securesms/recipients/RecipientUtil.java `shareProfileIfFirstSecureMessage`]
5. **El contacts sync solo da nombres de la agenda del telefono.** Escribe `name` solo si `recipient.isSystemContact` (o grupo); un remitente que no esta en la agenda solo puede nombrarse con el perfil. [verificado en codigo/fuente: And:app/src/main/java/org/thoughtcrime/securesms/jobs/MultiDeviceContactUpdateJob.kt:129,186] Ademas el blob lleva la FOTO de la agenda de cada contacto (bytes crudos tras cada registro, sin clave de perfil): fuente gratuita de avatar, pero puede hacer que el blob supere `attach::CAP` (4 MiB) y que TODO el sync falle. [verificado en codigo/fuente: And:lib/libsignal-service/.../DeviceContactsWriter.kt:14-35; MultiDeviceContactUpdateJob.kt `getSystemAvatar`] [inferido: que alguien llegue a 4 MiB]
6. **Stickers.** El `DataMessage.sticker.data` es un adjunto normal: basta el pipeline de adjuntos, sin tocar el pack. Signal solo descarga solo si el cifrado es <= 100 KiB (o segun ajuste de usuario) Y la conversacion es de confianza. Los animados son APNG (`image/png`), no WebP animado; no hay Lottie. Limites: 512x512, 300 KiB, 200 stickers/pack.
7. **Vistas previas.** Ningun cliente rellena `AttachmentPointer.thumbnail`; lo unico gratis es `blurHash` (campo 12, ~28 caracteres) + `width/height`. El proto del repo NO declara `blurHash`: `prost` lo descarta al decodificar y el puntero guardado lo pierde. El incremental MAC en Android solo se genera para video "faststart" (no fotos) y no sirve para previsualizar JPEG de linea base.
8. **Discrepancias de las ramas en curso:** seccion E (la mas grave: el bit 30 de `flags` viene del cable y hace pasar un adjunto cualquiera por "sticker"; la politica de descarga automatica no tiene control de confianza y usa 400 KB frente al limite de Signal de 100 KiB).

---

## A. Fotos de perfil (contactos y propia)

### A.1 De donde sale la profile key

| Fuente | Campo | Quien/cuando | Estado en el repo |
|---|---|---|---|
| Mensaje del contacto | `DataMessage.profileKey = 6` (32 B) | Android la pone solo si el destinatario `isSystemContact \|\| isProfileSharing`; profile sharing se activa al enviar el primer mensaje seguro del hilo [verificado en codigo/fuente: And:.../jobs/PushSendJob.kt:225-231; recipients/RecipientUtil.java] y al aceptar una solicitud | Se aprende en `receive.rs interpret()` (1:1 y grupos: la clave es la del remitente) [verificado en codigo/fuente: tresigma-core/src/receive.rs:199-202] |
| Mensaje de grupo | igual: `PushGroupSendJob` llama `.withProfileKey(...)` | cada miembro | cubierto por lo anterior [verificado en codigo/fuente: tresigma-core/src/receive.rs:199-202; And: busqueda `withProfileKey` -> jobs/PushGroupSendJob.java] |
| Transcript propio | `SyncMessage.Sent.message.profileKey` | nuestra clave (el mensaje es nuestro) | cubierto [verificado en codigo/fuente: receive.rs:225] |
| Vinculacion | `ProvisionMessage.profileKey = 6` | nuestra clave, una vez | guardada en `Account.profile_key` [verificado en codigo/fuente: And:lib/libsignal-service/src/main/protowire/Provisioning.proto; tresigma-core/src/flow.rs:28-29] |
| Contacts sync | `ContactDetails.profileKey` | NO existe: `reserved /* profileKey */ 6` | n/a [verificado en codigo/fuente: And:...SignalService.proto `ContactDetails`] |
| Storage Service (lectura) | `ContactRecord.profileKey = 3`, `AccountRecord.profileKey = 1` (+ `givenName/familyName`, `avatarUrlPath = 4`, `avatarUrl = 61`) | requiere el AEP/storageKey | NO implementado; diseno y riesgos en `docs/feature-parity.md` seccion 3 [verificado en codigo/fuente: And:lib/libsignal-service/src/main/protowire/StorageService.proto] |
| `SyncMessage.Keys` / `Request` | `Keys` solo lleva `accountEntropyPool=3`, `mediaRootBackupKey=4` (`storageService=1` y `master=2` reservados); `Request.Type` = UNKNOWN, CONTACTS=1, BLOCKED=3, CONFIGURATION=4, KEYS=5 | ninguna profile key de contactos | `Request{CONTACTS}` ya se usa [verificado en codigo/fuente: And:...SignalService.proto `SyncMessage.Keys`, `Request`; engine.rs `request_contacts`] |

Consecuencias:
- Un contacto cuyo primer mensaje llego ANTES de que activase profile sharing, o que nunca nos escribe, no tiene clave: no hay perfil ni avatar posibles sin Storage Service. [inferido a partir de las fuentes anteriores]
- La clave puede ROTAR (p. ej. el telefono rota la suya); si la que tenemos queda obsoleta, el servidor no encuentra la version y devuelve campos nulos (A.3). La nueva llega en el siguiente mensaje del contacto (o, para la nuestra, en un transcript). [inferido: la rotacion al bloquear a alguien la recuerdo del cliente, no la he leido]

### A.2 Todos los origenes de un nombre (para que un hilo no muestre el hash)

Orden que usa Signal: nombre del contacto de la agenda > nombre de perfil > nombre de usuario/numero. En esta consola:

| Origen | Cuando existe | Notas |
|---|---|---|
| Agenda del telefono (`ContactDetails.name`, campo 2) | solo si el contacto es de la agenda (`isSystemContact`) | [verificado en codigo/fuente: And:.../jobs/MultiDeviceContactUpdateJob.kt:129,186] ya implementado (`cn`) |
| Perfil (`name` del JSON, AES-GCM) | hace falta su profile key y una version encontrada | A.3-A.4; ya implementado |
| Storage `ContactRecord.givenName/familyName/systemGivenName/systemFamilyName/nickname` | con storageKey | fuera de alcance (feature-parity 3) |
| E.164 del certificado de remitente (sealed sender) | SOLO si el remitente usa el certificado `ACI_AND_E164`; con `ACI_ONLY` no hay numero | [verificado en codigo/fuente: fichero no comprobado en esta sesion] [inferido: existencia de los tipos `ACI_ONLY`/`ACI_AND_E164`] (la rama `feat/groups` ya lo usa como ultimo recurso) |
| Nombre de usuario (`username`) | solo Storage / grupos | no disponible |

Por que "sigue teniendo el hash" tras escribirnos (en orden de probabilidad, con la huella en `diag.txt`; ver tabla A.7): (a) no es de la agenda y el perfil se cerro en falso por `fetched=true` con `name=None` (200 con campos nulos); (b) su mensaje llego sin `profileKey` (no tiene profile sharing con nosotros todavia); (c) 3 errores transitorios del perfil dejan `tries>=3` para siempre; (d) la clave que tenemos es obsoleta (misma huella que (a)).

### A.3 Peticion y respuesta del perfil

- Peticion: `GET /v1/profile/{aci}/{version}` por el WebSocket autenticado (`{aci}` = UUID en minusculas con guiones; `{version}` = hex de 64 caracteres de `ProfileKey::get_profile_key_version(aci)`). [verificado en codigo/fuente: And:lib/libsignal-service/.../api/services/ProfileService.java `builder.path(String.format("/v1/profile/%s/%s", serviceId, version))`; Srv:controllers/ProfileController.java:227-257; LS:rust/zkgroup/src/api/profiles/profile_key_version.rs; tests de vectores en tresigma-core/src/profile.rs `key_version_matches_libsignal_vectors`]
- Autenticacion: un dispositivo vinculado va autenticado, y "las peticiones autenticadas nunca son no autorizadas: si el destino existe se devuelve OK, si no 404". NO hace falta `Unidentified-Access-Key` ni credencial. [verificado en codigo/fuente: Srv:auth/OptionalAccess.java `verify`] La UAK (cabecera `Unidentified-Access-Key`, 16 B = `AES-256(profileKey, [0..0,2])`) solo se usa para peticiones no autenticadas (sealed sender). [verificado en codigo/fuente: LS:rust/zkgroup/src/api/profiles/profile_key.rs:67-80; Srv:controllers/ProfileController.java:236 `@HeaderParam(UNIDENTIFIED_ACCESS_KEY)`]
- La variante `/v1/profile/{aci}/{version}/{credentialRequest}?credentialType=expiringProfileKey` solo sirve para obtener el credencial ZK (grupos, envio de grupo): no se necesita para nombre/avatar. [verificado en codigo/fuente: Srv:controllers/ProfileController.java:262-306]
- Limite de tasa: `rateLimiters.getProfileLimiter()` -> 429. [verificado en codigo/fuente: Srv:controllers/ProfileController.java `verifyPermissionToReceiveProfile`] (el repo ya espacia 5 s y espera 60 s tras 429).
- Respuesta 200 (`VersionedProfileResponse` + `BaseProfileResponse`), campos JSON: `identityKey`, `unidentifiedAccess`, `unrestrictedUnidentifiedAccess`, `capabilities` (mapa nombre->bool), `badges`, `uuid`, y los versionados `name`, `about`, `aboutEmoji`, `avatar` (String, ruta CDN0), `paymentAddress`, `phoneNumberSharing`. Todos los `byte[]` van en **Base64 estandar CON relleno**. [verificado en codigo/fuente: Srv:entities/VersionedProfileResponse.java, entities/BaseProfileResponse.java]
- **200 con campos nulos:** si la version no existe (re-registro, clave rotada, clave equivocada) el servidor responde 200 con `name/about/aboutEmoji/avatar/paymentAddress/phoneNumberSharing` nulos, no 404. [verificado en codigo/fuente: Srv:controllers/ProfileController.java:470-503 `maybeProfile.isEmpty()` + comentario "this can happen if an account re-registers"] 404 = la cuenta no existe. [verificado en codigo/fuente: Srv:auth/OptionalAccess.java]
- Que `avatar` sea `null` tambien es legitimo (sin foto); distinguirlo de "version no encontrada" exige ver si `name` tambien es nulo.

### A.4 Cifrado de cada campo

Todos los campos v1: AES-256-GCM, clave = los 32 bytes de la profile key, **nonce de 12 B delante, tag de 16 B detras, sin AAD**: `nonce || ciphertext || tag` (sobrecarga 28 B). [verificado en codigo/fuente: And:lib/libsignal-service/.../api/crypto/ProfileCipher.java (`ENCRYPTION_OVERHEAD = 28`, `GCMParameterSpec(128, nonce)`); Desk:ts/Crypto.node.ts `encryptProfile/decryptProfile`; LS:rust/net/chat/src/grpc/profiles/profile_utils.rs `v1`]

| Campo | Relleno de texto plano (ceros a la derecha) | Longitud del cifrado | Formato |
|---|---|---|---|
| `name` | 53 o 257 B | 81 o 285 B | `given \0 family` en UTF-8 |
| `about` | 128, 254 o 512 B | 156, 282 o 540 B | UTF-8 |
| `aboutEmoji` | 32 B | 60 B | UTF-8 |
| `phoneNumberSharing` | 1 B | 29 B | 0/1 |
| `paymentAddress` | con longitud (`u32 LE`+datos), 554 B | 582 B | no usar |

[verificado en codigo/fuente: And:.../ProfileCipher.java (`NAME_PADDED_LENGTH_1/2`, `ABOUT_*`, `EMOJI_PADDED_LENGTH`, `getTargetNameLength`); Desk:ts/Crypto.node.ts `PaddedLengths`; LS:.../profile_utils.rs `V1_NAME_ALLOWED_SIZES = [81, 285]`, `V1_ABOUT_ALLOWED_SIZES`, `V1_ABOUT_EMOJI_ALLOWED_SIZES = [0, 60]`, `V1_PHONE_NUMBER_SHARING_ALLOWED_SIZES = [29]`] Un campo no establecido llega vacio/nulo y NO esta autenticado ("an empty input is unauthenticated"). [verificado en codigo/fuente: LS:.../profile_utils.rs `decrypt_keeping_padding`] `tresigma-core/src/profile.rs` (`gcm_open`, `open_name`) coincide con esto. Desktop quita los ceros finales y parte por el primer `\0`. [verificado en codigo/fuente: Desk:ts/Crypto.node.ts `decryptProfileName`]

**El avatar** (el blob de CDN, no el JSON) usa el mismo esquema sin relleno: `nonce(12) || ciphertext || tag(16)`, misma clave, sin AAD; el texto plano es la imagen tal cual. [verificado en codigo/fuente: And:.../crypto/ProfileCipherInputStream.java (lee 12 B de nonce y mantiene los ultimos 16 B como tag); ProfileCipherOutputStream; And: lib/network/.../service/ProfileServiceV2.kt `ProfileCipherOutputStream.getCiphertextLength(avatar.length)`]

**Aviso de migracion ("Profiles v2").** El `vendor/libsignal` de hoy trae un perfil v2 distinto: un unico blob `data` con `PlaintextProfileData` (protobuf con `givenName`, `familyName`, `about`, `aboutEmoji`, `avatarUrl` (URL completa), `phoneNumberSharing`), relleno PKCS#7 a bloques de 255 B, cifrado AES-256-CTR con tag HMAC-SHA256 de 32 B, claves por HKDF de la profile key con la etiqueta `"20261123 Profilesv2 data"` y MAC ligado al ACI; la respuesta lleva `etag` (TupleHash256 de los campos) y existe el modo "legacy" para v1; la API es gRPC (`org.signal.chat.profile.Profile/GetProfile`), y `SetProfile` falla con `ProfilesV2CapabilityRequired` si faltan capacidades. [verificado en codigo/fuente: LS:rust/net/chat/src/grpc/profiles/profile_utils.rs `mod v2`, `compute_profile_etag`; LS:rust/net/grpc/proto/org/signal/chat/profile.proto, PlaintextProfileData.proto; And:lib/network/.../service/ProfileServiceV2.kt] Android ya guarda el avatar como URL completa y acepta ambas formas (`ProfileAvatarUrl.resolve`). [verificado en codigo/fuente: And:.../profiles/ProfileAvatarUrl.kt] No sabemos si el servidor de produccion ya los sirve ni cuando dejara de servir REST v1 (el gRPC usa `grpc.chat.signal.org` con TLS 1.3 minimo). [inferido; ver tambien F] Hoy el repo funciona con v1 (los nombres se descifran en la consola real segun el usuario); hay que vigilarlo: si `name` empieza a llegar vacio con 200, probar el camino v2.

### A.5 Descarga y formato del avatar

- Host/URL: CDN 0 -> `https://cdn.signal.org/<avatar>` (Android concatena `url + "/" + path` sin codificar; Desktop expande `cdnUrl0/<ruta>`; iOS pasa por `ProfileAvatarCdn.cdn0`). [verificado en codigo/fuente: And:lib/libsignal-service/.../internal/push/PushServiceSocket.java:445-453,511-525; Desk:ts/util/profileAvatarUrl.preload.ts; iOS:SignalServiceKit/Profiles/OWSProfileManager.swift:1553-1568] Peticion sin cabeceras especiales; Android solo anade `Range` para reanudar.
- Ruta real: `profiles/` + `Base64.getUrlEncoder()` (alfabeto `A-Za-z0-9-_`, CON relleno) de 16 B -> `profiles/` + 22 caracteres + `==`. [verificado en codigo/fuente: Srv:util/ProfileHelper.java:86-90] El `=` es legal en una linea de peticion; Android no lo codifica.
- Tope: Android 10 MB de seguridad (`AVATAR_DOWNLOAD_FAILSAFE_MAX_SIZE`); el servidor 10 MiB. [verificado en codigo/fuente: And:profiles/AvatarHelper.java:36; Srv:ProfileHelper.java]
- **Formato de imagen que SUBEN los clientes oficiales: JPEG.** Android: `AvatarRenderer` -> `Bitmap.compress(JPEG, 80)` de 1024x1024 (`AvatarHelper.AVATAR_DIMENSIONS`); `AvatarHelper` declara `MediaUtil.IMAGE_JPEG`. iOS: `jpegDataSafe(compressionQuality: 0.95)` de 1024x1024. Desktop: `processImageFile` 512x512 `cover` + `canvasToBytes` (tipo por defecto JPEG). [verificado en codigo/fuente: And:avatar/AvatarRenderer.kt:117-129, profiles/AvatarHelper.java:187; iOS:OWSProfileManager.swift:49-63; Desk:ts/util/processImageFile.dom.ts, ts/util/canvasToBlob.dom.ts] Ninguno genera WebP para avatares; un avatar WebP/PNG solo vendria de clientes no oficiales. [inferido para terceros] Android para fotos de galeria usa `ProfileMediaConstraints` (640 px, 5 MiB). [verificado en codigo/fuente: And:profiles/ProfileMediaConstraints.java] [inferido: que esa ruta tambien acabe en JPEG]
- **Android no descarga el avatar de desconocidos** (`shouldBlurAvatar`): guarda la ruta pero no el fichero hasta que el usuario lo desbloquea. [inferido: recuerdo de `Recipient.shouldBlurAvatar` (no leido en esta sesion; la condicion exacta no esta comprobada) y de `RetrieveProfileAvatarJob`] En la consola hoy se descarga el de cualquiera que nos mande una clave (ver E, D.A).
- Un 404 del CDN significa "ya no hay imagen": Android borra el avatar local. [verificado en codigo/fuente: And:jobs/RetrieveProfileAvatarJob.java onRun, catch `NonSuccessfulResponseCodeException`]
- Avatar de grupo: otro cifrado (clave de blob del grupo, no la profile key): `retrieveGroupsV2ProfileAvatar` devuelve los bytes crudos. [verificado en codigo/fuente: And:.../SignalServiceMessageReceiver.java:84-89]

### A.6 Avatar propio y subida

- Lectura: es el mismo `GET /v1/profile/{nuestro aci}/{version}` con la clave de `Account.profile_key` (el servidor lo trata como "self"). [verificado en codigo/fuente: Srv:ProfileController.java `isSelfProfileRequest`; tresigma-core/src/engine.rs:146-152] Si nuestro telefono rota la clave, la de la consola queda obsoleta y el perfil propio viene con campos nulos hasta que un transcript `Sent` traiga la nueva. [inferido, ver A.1]
- Subida (fuera de alcance, solo nota): `PUT /v1/profile` con `avatar: UPDATE`, el servidor responde `ProfileAvatarUploadAttributes {key, credential, acl, algorithm, date, policy, signature}` y el cliente hace un POST multipart a `cdn.signal.org` con `ProfileCipherOutputStream`. [verificado en codigo/fuente: Srv:controllers/ProfileController.java:158-224,569-575; And:lib/network/.../service/ProfileServiceV2.kt `uploadAvatar`] **Riesgo de perdida de datos:** subir el perfil sin el fichero de avatar actual lo borra del servidor ("uploading without the avatar file deletes it"); una consola vinculada que nunca ha visto el avatar propio NO debe llamar a `PUT /v1/profile`. [verificado en codigo/fuente: And:jobs/RetrieveProfileAvatarJob.java (comentario de `forBackupRestore`)]

### A.7 Por que una consola con nombres puede no mostrar avatares: causas y como distinguirlas

Fuentes de diagnostico existentes: `diag.txt` (`engine.diag()`): `last="..."` (`last_ev`), `todo=<perfiles pendientes>/<avatares pendientes>`, `prof=[nombres ok, 404, fallos, avatares ok, avatares inutilizables, recibos enviados, recibos recibidos, contactos nombrados]` (`pstat[0..7]`). [verificado en codigo/fuente: tresigma-core/src/engine.rs:138,170] Cadenas literales de `last_ev` que interesan: `profile 200 name=<bool> avatar=<path|rejected|none>`, `profile 404`, `profile status=<n>`, `profile err=...`, `avatar path rejected len=<n>`, `avatar: <error>`.

| # | Causa candidata | Como se ve en el log | Origen en el codigo |
|---|---|---|---|
| C1 | Avatar mayor que 512 KiB (iPhone q0.95) | `last="avatar: adjunto demasiado grande"`, `prof[4]` sube, nunca `prof[3]` | `AV_CAP`, `Http::feed` (attach.rs); `Bg::Av` -> `av_fail` x3 -> `av_failed` |
| C2 | La contraparte no tiene avatar (legitimo) | `profile 200 name=true avatar=none` | `ProfileJson.avatar = None` |
| C3 | Clave obsoleta / version no encontrada: 200 con TODO nulo | `profile 200 name=false avatar=none` (cuenta en `prof[2]` aunque sea 200) y el contacto sigue con hash; no se reintenta (`fetched=true`) | A.3; `prof_step` pone `fetched=true` incondicionalmente |
| C4 | Ruta con `=` rechazada | `avatar path rejected len=24+9` y `avatar=rejected` | ya corregido en `20221c9`; si el log muestra `avatar=path` esta descartada |
| C5 | Fallo TLS/conexion al CDN | `dl_open` falla: NO se escribe `last_ev` (silencioso) y se llama `av_fail`; o `avatar: <texto de tls.c>` si falla durante la lectura. Sin `last=avatar` y `prof[4]` subiendo = esta | engine.rs `bg_start` (rama `else { self.av_fail }`) |
| C6 | Estado HTTP distinto de 200 (301/302/307 por redireccion, 403, 404) | `last="avatar: CDN: http/1.1 302 found"` (la cabecera se pasa a minusculas) | `Http::feed` solo acepta 200; (que Android siga redirecciones es [inferido]) y trata 404 como "sin imagen" |
| C7 | `bad tag`: clave equivocada para ese blob o blob corrupto | `last="avatar: bad tag"`; marca `av_failed=true` AL INSTANTE, sin reintentos | `Bg::AvDec` |
| C8 | Formato no soportado (WebP/GIF) o imagen enorme | `last="avatar: <error de decode>"` (WebP: "avatar: webp failed" solo con la rama stickers) | `tresigma_media::decode` |
| C9 | Resultado mayor de 255 px (no ocurre con `Cover(24,24)`) | silencioso: `av_failed=true` sin `last_ev` | `Ok(_) =>` en `AvDec` |
| C10 | 3 fallos transitorios previos ya cerraron el registro | `todo=0/0` con contactos con ruta pero sin miniatura; nunca se reintenta | `av_failed`/`tries>=3` persistidos |
| C11 | El contacto no esta nunca en la cola: no tenemos su clave | `todo` no lo incluye; hilo con hash | A.1 |
| C12 | Perfil bloqueado por limite 429 | `prof_next` +60 s, sin `last_ev` | engine.rs `prof_step` |

Orden de ataque sin hardware: C1/C3/C10/C5 (los tres primeros son las que el codigo hace "permanentes"). Para separar C3 de C2 hace falta que el log diga si `name` era nulo; hoy lo dice (`name=false`).

Atencion a la cola de avatares: la exploracion inicial (`prof_scanned`) solo reencola los que tienen `path != "" && thumb.is_none() && !av_failed`, asi que los ya marcados `av_failed` nunca vuelven. [verificado en codigo/fuente: tresigma-core/src/engine.rs prof_step]

---

## B. Stickers

### B.1 Estructura y recepcion minima (solo `data`)

- `DataMessage.sticker = 11 { packId = 1 (16 B), packKey = 2 (32 B), stickerId = 3 (uint32), data = 4 (AttachmentPointer), emoji = 5 }`. [verificado en codigo/fuente: And:lib/libsignal-service/src/main/protowire/SignalService.proto `DataMessage.Sticker`]
- `data` es un adjunto NORMAL (clave de 64 B propia, digest, cdnKey/cdnId, cdnNumber, `size`...). Android lo inserta en la tabla de adjuntos del mensaje y lo descarga con `AttachmentDownloadJob` como cualquier adjunto (con prioridad alta y sin esperar a que termine una llamada). [verificado en codigo/fuente: And:app/src/main/java/org/thoughtcrime/securesms/messages/DataMessageProcessor.kt:931-982,1802-1822] Rechaza el sticker ("Malformed sticker!") si falta `packId`, `packKey`, `stickerId` o `data`, y solo conserva el `emoji` si `EmojiUtil.isEmoji`. Si el sticker ya esta instalado usa la copia local.
- Reenvio: Android re-sube el sticker como adjunto normal y envia `Sticker{packId, packKey, stickerId, emoji, attachment}`. [verificado en codigo/fuente: And:jobs/PushSendJob.kt:398-421] Por eso el `digest` de un mismo sticker cambia cada vez que alguien lo envia (ver E, discrepancia 4).
- iOS y Android fijan el limite de descarga automatica de stickers en 100 KiB de CIFRADO (`alwaysLimit`/`SMALL_ATTACHMENT_SIZE`); por encima aplica la preferencia de foto del usuario; ademas Android exige conversacion "de confianza". [verificado en codigo/fuente: iOS:SignalServiceKit/Messages/Attachments/V2/Downloads/AutoDownloadPolicy.swift:17-21,60-65; And:util/AttachmentUtil.kt:32-33,58-61,106]
- Renderizado: el sticker es un adjunto de imagen (marcado con `isSticker`/`stickerLocator`), sin burbuja. La app lo dibuja a tamano fijo; los animados se reproducen (Android tiene transcodificador APNG). [inferido: no se han leido los ficheros de dibujo de stickers de Android/iOS] El detalle de dibujo (tamano exacto) no se ha leido. [inferido]

### B.2 Packs: manifiesto, claves y rutas (si se quiere ver/instalar/enviar)

- Rutas (CDN 0, sin autenticacion): `GET https://cdn.signal.org/stickers/<packId en hex, 32 car.>/manifest.proto` y `.../stickers/<packId>/full/<stickerId>`. Android limita ambas descargas a 1 MiB. [verificado en codigo/fuente: And:lib/libsignal-service/.../PushServiceSocket.java:153-154,423,437; Srv:controllers/StickerController.java (creacion de `stickers/<id>/manifest.proto` y `/full/<i>`)]
- Claves: `packKey` (32 B; en enlaces y en Android va en hex de 64 caracteres) -> `HKDF-SHA256(ikm = packKey, salt = 32 ceros, info = "Sticker Pack", longitud 64)` = `aesKey(32) || macKey(32)`. [verificado en codigo/fuente: Desk:sticker-creator/src/util/crypto.ts (`PACK_KEY_SALT = new Uint8Array(32)`, `'Sticker Pack'`); And:.../crypto/AttachmentCipherInputStream.kt `createForStickerData`; And:.../StorageService.proto (comentario `aesKey = HKDF(input = packKey, salt = 32 zero bytes, info = "Sticker Pack")`)]
- Formato del blob: igual que un adjunto: `IV(16) || AES-256-CBC/PKCS7 || HMAC-SHA256(macKey, IV||ct)(32)`; SIN digest ni longitud de texto plano (el relleno es el PKCS7). [verificado en codigo/fuente: And:.../AttachmentCipherInputStream.kt `createForStickerData`: verifica el MAC con `encryptedDigest = null`]
- Manifiesto descifrado = protobuf `Pack { title=1, author=2, cover=3 Sticker, stickers=4 repeated Sticker{id=1, emoji=2, contentType=3} }`. [verificado en codigo/fuente: And:lib/libsignal-service/src/main/protowire/StickerResources.proto]
- Limites: `GET /v1/sticker/pack/form/{count}` 1..201; sticker <= 300 KiB (+1 KiB de sobrecarga), manifiesto <= 10 KiB; el creador acepta 1..200 stickers, 512x512, 300 KiB; Android trunca los manifiestos a `MAX_STICKERS_PER_PACK`. [verificado en codigo/fuente: Srv:controllers/StickerController.java:39-40,50; Desk:sticker-creator/src/constants.ts; And:jobs/StickerPackDownloadJob.java:156-160]
- Instalacion/sincronizacion: `SyncMessage.stickerPackOperation = 10 { packId, packKey, type INSTALL=0 | REMOVE=1 }` (evento, no inventario), y en Storage Service `InstalledStickerPackRecord{packId, packKey, position}`, `HiddenStickerPackRecord`, `FavoriteStickerRecord`. No existe `Request.Type` para pedir los packs. [verificado en codigo/fuente: And:...SignalService.proto `StickerPackOperation`, `Request`; StorageService.proto:345-386]

### B.3 Formatos de imagen y animacion

- Estaticos: **WebP** a 512x512, calidad 0.8 (el creador de Desktop). Animados: **APNG** con `contentType = "image/png"`, cuadrados, 10..512 px, bucle infinito. Packs antiguos pueden tener PNG. [verificado en codigo/fuente: Desk:sticker-creator/src/util/processImage.ts:18-30,57-117]
- **No hay Lottie** en los stickers: los JSON `lottie_*.json` de Android son animaciones de interfaz (pagos, candado, etc.) y no hay referencias a Lottie/TGS en Desktop ni iOS en el arbol de ficheros. [verificado en codigo/fuente: busqueda en los arboles de And, Desk, iOS `lottie|apng|tgs`; And:app/src/main/res/raw/lottie_*.json]
- Un APNG vuelve a ser un PNG valido: un decodificador PNG que ignore `acTL/fcTL/fdAT` muestra la imagen por defecto (IDAT). [inferido de la especificacion APNG; probar con un APNG real, ver F]

### B.4 Diseno minimo para ESTE codigo y que falta para explorar/enviar

| Nivel | Contenido | Dependencias nuevas | Riesgo |
|---|---|---|---|
| S1 recibir (en `feat/stickers-webp`) | `data` como adjunto, politica de descarga automatica, cache de miniaturas | decoder WebP | ver E |
| S2 "packs que me han enviado" | guardar `(packId, packKey)` vistos en stickers recibidos (32+16 B por pack) y ofrecer sus stickers via cdn0 sin Storage Service | `GET stickers/<id>/manifest.proto`, HKDF (ya hay `hkdf`/`hmac`?), descifrado MAC-only | bajo: peticiones anonimas a cdn0; los packs son datos de terceros: todo lo de B.2 se valida con la clave |
| S3 packs instalados | lista de packs del usuario: `InstalledStickerPackRecord` (Storage Service, feature-parity 3) o eventos `stickerPackOperation` (solo cambios futuros) | storageKey | medio (nueva clave, ver feature-parity 3.7) |
| S4 enviar | descargar el sticker del pack, re-subirlo como adjunto normal (flujo de `upload.rs` de la nota de voz), `Sticker{...}` + transcript `Sent` | upload ya existe | medio: nuevo emisor de adjuntos; el sticker enviado debe llevar `packId/packKey/stickerId` correctos o el receptor lo rechaza |

---

## C. Vistas previas de fotos en el chat

### C.1 Campos del puntero y quien rellena que

`AttachmentPointer`: `cdnId=1`/`cdnKey=15` (oneof), `clientUuid=20`, `contentType=2`, `key=3` (64 B), `size=4` (texto plano sin relleno), `thumbnail=5`, `digest=6`, `incrementalMac=19`, `chunkSize=17`, `fileName=7`, `flags=8` (VOICE_MESSAGE=1, BORDERLESS=2, GIF=8; el 4 esta reservado), `width=9`, `height=10`, `caption=11`, `blurHash=12`, `uploadTimestamp=13`, `cdnNumber=14`, `audioWaveform=21`, `audioDurationSeconds=22`. [verificado en codigo/fuente: And:...SignalService.proto `AttachmentPointer`]

| Campo | Android | iOS | Desktop |
|---|---|---|---|
| `blurHash` | imagenes y video (`BlurHashEncoder`, 4x3 componentes, `inSampleSize=16`) | si (4x3, miniatura de 200 px, maxLength 100) | si (4x3, 200x200) |
| `width/height` | si | si | [inferido] |
| `thumbnail` | NUNCA: `SignalServiceAttachmentStream.preview = Optional.empty()` | no se escribe | [inferido] |
| `incrementalMac` + `chunkSize` | SOLO si el adjunto es video "faststart": `PushAttachmentData(... incremental = attachment.isFaststart() ...)` | cualquier adjunto que tenga uno, con limite por sobre (`IncrementalMacLimiter`, config remota) | [inferido: no leido] |

[verificado en codigo/fuente: And:app/.../attachments/AttachmentUploadUtil.kt:89-93,101-130; And:lib/libsignal-service/.../messages/SignalServiceAttachmentStream.kt:28,60; And:.../SignalServiceMessageSender.java:826-870; And:.../internal/push/PushAttachmentData.kt:21; And:lib/blurhash/.../BlurHashEncoder.java:42-58; iOS:SignalServiceKit/Messages/Attachments/BlurHash.swift (maxLength 100, componentes 4x3, 200 px); iOS:.../ReferencedAttachment.swift:210-285; iOS:.../IncrementalMacLimiter.swift; Desk:ts/util/imageToBlurHash.dom.ts]

Miniatura en el receptor: Signal NO envia miniatura; el receptor la genera localmente a partir del fichero ya descargado y, mientras tanto, pinta el blurHash. `AttachmentPointer.thumbnail` es heredado. [verificado en codigo/fuente: And:SignalServiceAttachmentStream.kt:60 (preview vacio siempre); And:lib/blurhash/.../BlurHashDecoder.java (uso como marcador); [inferido en lo del receptor generando la miniatura; no leido] [inferido: el detalle de pintado]

Tamano de las fotos que envian: Desktop las reescala a 1600 px (nivel 1: calidad 0.7, <= 1 MiB; nivel 2: 2048 px / 1.5 MiB; nivel 3: 4096 px / 3 MiB). [verificado en codigo/fuente: Desk:ts/util/scaleImageToLevel.dom.ts:20-50] Los mismos niveles en Android/iOS: [inferido]. Una foto de movil tipica llega pues de 0.2 a 3 MiB, no de 1.5 MB de 4 MP.

### C.2 BlurHash: formato y coste

- Cadena de `4 + 2*nx*ny` caracteres: 1 de componentes `(nx-1) + (ny-1)*9` (de ahi `nx, ny` en 1..9), 1 de maximo AC `(v+1)/166`, 4 de color medio DC (sRGB `0xRRGGBB`), `2*(nx*ny-1)` de AC (cada una `R*361 + G*19 + B`, valores 0..18 centrados en 9, `signPow((x-9)/9, 2) * maxAC`). Alfabeto base-83: `0-9A-Za-z#$%*+,-.:;=?@[]^_{|}~`. Los clientes mandan 4x3 = 28 caracteres. [verificado en codigo/fuente: https://raw.githubusercontent.com/woltapp/blurhash/master/Algorithm.md; And:lib/blurhash/src/main/java/org/signal/blurhash/BlurHashDecoder.java, Base83.java, BlurHashUtil.java; iOS:.../BlurHash.swift]
- Decodificar: por pixel, `sum_j sum_i C_ji * cos(pi*x*i/W) * cos(pi*y*j/H)` en lineal, luego a sRGB. Android no valida el alfabeto (un caracter invalido da basura); iOS valida largo <= 100 y alfabeto. [verificado en codigo/fuente: And:BlurHashDecoder.java `decode` (comprueba `length() == 4 + 2*nx*ny`); iOS:BlurHash.swift (`maxLength = 100`, `validCharacterSet`)]
- Vector de prueba (calculado aqui con el algoritmo de referencia de `BlurHashDecoder.java`, no copiado de ninguna fuente): `LlMF%n00%#MwS|WCWEM{R*bbWBbH` es 4x3, `maxAC = 0.28916`, color medio DC = `(193, 154, 138)`; decodificado a 32x32, `(x,y)`: `(0,0) -> (91,67,0)`, `(31,0) -> (249,245,238)`, `(0,31) -> (158,112,66)`, `(16,16) -> (181,107,80)`, `(31,31) -> (244,223,221)` (con redondeo `+0.5` como `BlurHashUtil.linearTosRGB` de Android). [inferido: reimplementacion propia de Algorithm.md y del decodificador de Android, no contrastada ejecutando un decodificador oficial]
- Coste en la 3DS: para una miniatura de 32x24 (768 pixeles) con 12 componentes son ~9 200 pares de `cos`; con tablas `cos(pi*x*i/W)` precalculadas por columna/fila son 768*12 MACs: despreciable frente al decodificado JPEG. Sin red, sin disco, ~28 bytes que YA estan en el puntero. [inferido]
- Seguridad: es una cadena de un remitente (no confiable): acotar largo (<= 100 como iOS, 4+2*81=166 como maximo teorico), validar el alfabeto y que `len == 4 + 2*nx*ny` ANTES de decodificar; tablas de tamano fijo; nada que asignar en funcion de un valor del cable.

### C.3 Incremental MAC: que es y si sirve a una 3DS

- Definicion exacta: el MAC es HMAC-SHA256 con la `macKey` del adjunto (los ultimos 32 B de la clave de 64 B) calculado sobre el flujo CIFRADO completo (`IV || ciphertext || mac final de 32 B`, porque `IncrementalMacOutputStream` envuelve la salida del cifrador). Se emite un MAC en cada multiplo de `chunkSize` bytes y un ultimo MAC al terminar; cada uno cubre **el prefijo completo** (el HMAC en curso se clona en cada limite), no solo el trozo: `mac_k = HMAC(macKey, datos[0 .. min(k*chunk, total)])`; el ultimo es el HMAC total. `incrementalMac` = concatenacion de los MACs de 32 B en orden. [verificado en codigo/fuente: LS:rust/protocol/src/incremental_mac.rs (`Incremental::update_chunk`, test `incremental_macs_are_valid`, `Validating::finalize` exige que quede un unico MAC = el final); And:.../internal/push/http/AttachmentCipherOutputStreamFactory.kt `createIncrementalFor` (usa `key[32..]`)]
- Tamano de trozo: `chunkSize` viaja en el puntero; el emisor lo infiere asi: minimo 64 KiB, objetivo de 8 KiB en total de MACs (256 trozos), maximo 2 MiB: para datos < 16 MiB el trozo es 64 KiB (~24 trozos para 1.5 MB). [verificado en codigo/fuente: LS:rust/protocol/src/incremental_mac.rs `calculate_chunk_size` (`MINIMUM_CHUNK_SIZE = 64 KiB`, `TARGET_TOTAL_DIGEST_SIZE = 8 KiB`)]
- Verificacion parcial en el cliente: al ir recibiendo, el receptor solo libera los trozos ya validados; las comprobaciones de longitud total, digest y MAC final se hacen aparte (`IncrementalMacAdditionalValidationsInputStream`), y Android no valida el digest completo hasta leer todo. [verificado en codigo/fuente: And:.../crypto/IncrementalMacAdditionalValidationsInputStream.kt; AttachmentCipherInputStream.kt `create`]
- AES-CBC permite descifrar un prefijo (cada bloque necesita solo el anterior), asi que un prefijo alineado a 64 KiB se puede autenticar (HMAC acumulado) y descifrar. [inferido de la estructura CBC + HMAC acumulado]
- **No sirve para previsualizar fotos:** (1) Android solo genera incremental MAC para video faststart, asi que un JPEG de Android NO lo trae; (2) Signal reencoda las fotos (canvas/`Bitmap.compress`): JPEG de LINEA BASE y sin miniatura EXIF, de modo que un prefijo es solo la banda superior; solo un JPEG progresivo daria una vista completa de baja calidad. [verificado en codigo/fuente: And:.../PushAttachmentData.kt:21 y SignalServiceMessageSender.java:832-835; Desk:ts/util/canvasToBlob.dom.ts] [inferido: el codificador JPEG de Android/Chrome por defecto no produce progresivo] (3) Los MACs de un adjunto de 1.5 MB ocupan ~800 B pero un video grande llegaria a ~8 KiB, por encima de `MAX_POINTER = 2048` (store.rs:19): guardarlo en el puntero romperia el mensaje. Conclusion: NO anadir `incrementalMac=19` al proto guardado.
- `Range` en el CDN: Android reanuda con `Range: bytes=<offset>-` y trata 416 como "borrar y reintentar", lo que presupone que el CDN responde 206; no he podido comprobarlo (prohibido contactar) y los CDN 2 (GCS) y 3 (TUS) son distintos. [verificado en codigo/fuente: And:PushServiceSocket.java:535-538,571-572; Srv:controllers/AttachmentControllerV4.java (cdn 2 = GCS, 3 = TUS)] [inferido: el soporte real de `Range` en lectura] Alternativa que no depende del servidor: leer solo los primeros N bytes y cerrar la conexion TLS (el emisor sigue enviando solo lo que cabe en la ventana TCP).

### C.4 Descarga automatica: politicas de los clientes y ciphertext

- Longitud cifrada de un adjunto: `padded = max(541, floor(1.05^ceil(log(size)/log(1.05))))`; `cifrado = 16 (IV) + 32 (MAC) + (padded/16 + 1)*16`. `size` del puntero es el texto plano sin relleno. [verificado en codigo/fuente: And:.../internal/crypto/PaddingInputStream.java:58-60; And:.../crypto/AttachmentCipherStreamUtil.kt `getCiphertextLength`] Android descarga con tope = esa longitud esperada (no un tope fijo). [verificado en codigo/fuente: And:jobs/AttachmentDownloadJob.kt:327-362 (`downloadLimit = minOf(expectedCiphertextSize, maxReceiveSize)`)]
- Android: no descarga solo de conversaciones no confiables (`isSystemContact || isProfileSharing || mensaje saliente || self`; en grupos, grupo con profile sharing o remitente confiable); sin `size` declarado no descarga; tope 200 MiB; stickers y notas de voz <= 100 KiB siempre, el resto segun ajustes por tipo y por red (wifi/roaming/movil). [verificado en codigo/fuente: And:util/AttachmentUtil.kt (lineas 100-112 y 206-243 leidas)]
- iOS: avatar, enlace, respuesta, texto = siempre; sticker < 100 KiB siempre; foto segun preferencia; tope 200 MiB. [verificado en codigo/fuente: iOS:.../Downloads/AutoDownloadPolicy.swift]

---

## D. Plan de implementacion para ESTE codigo

Presupuesto de la Old 3DS (una consola, `docs/hw-results/README.md`): descifrado de adjunto de 1.5 MB (SHA-256 del blob + HMAC + AES-CBC) = 1.84 s (~1.2 MB/s); decodificar un JPEG de 4 MP completo = 1.74 s (~0.43 us/pixel; con escalado DCT 1/8 menos [inferido]); AES-GCM ~1.3 MB/s; PNG 800x480 0.78 s. Heap util ~64 MB [inferido: el README no lo indica]; el flujo actual guarda el blob entero en RAM (<= 4 MiB) y lo descifra en sitio. [verificado en codigo/fuente: docs/hw-results/README.md; tresigma-media/src/cipher.rs `decrypt_in_place`]

### D.A Fotos de perfil (prioridad alta, casi todo verificable sin hardware)

Pasos, de menor a mayor esfuerzo:
1. **Subir `AV_CAP` a 1 MiB** y registrar el motivo exacto: `avatar: N bytes > cap` en vez del generico (engine.rs:58, attach.rs `Http`). Memoria: un blob de hasta 1 MiB + escalado DCT en streaming = pico < 2 MiB. Tiempo por avatar (1024x1024, ~0.3-0.7 MB): descifrado GCM ~0.3-0.5 s + decodificacion ~0.3-0.5 s + handshake TLS a `cdn.signal.org` (RSA, 1 conexion por avatar, ~0.5-1 s [inferido]) = 1-2 s en segundo plano, de uno en uno. [inferido]
2. **Reinicio unico y reintentos con retroceso** (sin cambiar el formato de registro): una marca `mig/av2` que al arrancar limpie `av_failed` y `tries` de todos los `pc/*` con `path != ""` y `thumb == None`; y sustituir "3 fallos = permanente" por reintento con retroceso (1 h, 24 h, 7 d) usando el campo libre que haya o un fichero aparte. Reintentos de `perfil` igual: `fetched=true` con `name` vacio y sin `path` es "version no encontrada"; reintentar tras 6 h y al llegar un mensaje nuevo con clave distinta, acotado.
3. **Distinguir causas en el log** (cero riesgo): escribir `last_ev` tambien en el fallo de `dl_open`, incluir el estado HTTP y `Content-Length` en `avatar: ...`, y el tipo de imagen (magic `FFD8`/`89PNG`/`RIFF....WEBP`) en los errores de decodificacion. Anadir al `diag` el numero de contactos con `key` pero sin `path`, con `path` pero sin miniatura y con `av_failed`.
4. **Control de confianza para descargar avatares** como Android: bajar el avatar solo si el contacto esta en `cn` (agenda), o el hilo tiene un mensaje saliente nuestro (incluido el transcript del telefono). Al resto, solo guardar la ruta. Reduce superficie de ataque y trafico.
5. **Fotos de la agenda del contacts sync** como respaldo para contactos de la agenda sin avatar de perfil: parsear los bytes que siguen a cada registro (hoy `apply_contacts` solo los salta), decodificar a 24x24 si `length <= 128 KiB`. No necesita clave de perfil ni red. Atencion: el blob entero ya esta limitado por `attach::CAP` (4 MiB) y cae si la agenda trae muchas fotos (mensaje `contacts blob: adjunto demasiado grande`); subir el tope solo para este blob a 8 MiB cuesta heap pero es viable [inferido: 64 MB de app]. Medir con `diag` antes.
6. **Enviar nuestra profile key** en los `DataMessage` salientes a hilos con profile sharing (regla de Android: contacto de agenda o primer mensaje seguro; hoy no se envia nunca [verificado en codigo/fuente: busqueda de `profile_key` en tresigma-core/src/send.rs, sin resultados]). Efecto: el contacto ve nuestro nombre/foto si aun no tiene nuestra clave. Es una decision de privacidad, no un arreglo: por defecto solo en hilos con `cn` o donde el usuario ya haya escrito.
7. **Avatar propio:** ya hay clave sembrada; arreglar los puntos 1-3 lo cubre. No subir avatares (A.6).
8. **Vigilancia v2** (A.4): si `profile 200 name=false avatar=none` aparece de forma masiva para claves recientes, evaluar el camino v2 (requiere gRPC/HTTP2: fuera de alcance con TLS 1.2/mbedtls).

Verificable sin hardware: tamano de `AV_CAP`, `Http` con cabeceras 302/404, `bad tag`, migracion, reintentos, agenda -> miniatura (sim_net con un blob de contactos con foto) y rutas con `==`. Solo en hardware real: el handshake TLS y la respuesta real de `cdn.signal.org` (redirecciones, `Content-Length`, HTTP/1.0 aceptado), tiempos reales.

### D.B Stickers

- Antes de fusionar `feat/stickers-webp`, corregir las discrepancias E1-E6 (sobre todo el enmascarado de `flags` y la confianza).
- Prueba nueva: APNG real de un pack (la ruta de `png` crate debe devolver la imagen por defecto).
- S2 ("packs vistos") solo cuando S1 este estable; guardar `(packId, packKey)` y acotar a, p. ej., 32 packs. S4 (enviar) depende de `upload.rs`; en el pack de Signal el sticker se descarga con la clave del pack (MAC-only) y se re-sube como adjunto normal.
- Heap: manifiesto <= 10 KiB; sticker <= 301 KiB cifrado; decodificar a 96x96 (bubble). Tiempo por sticker: descifrado ~0.25 s a 300 KiB + decodificacion WebP ~0.7 s (cifra de la rama, no medida aqui) [inferido].
- Verificable offline: formato de manifiesto, HKDF (se puede generar un vector con un pack falso), MAC-only, tope. Solo hardware: tiempos de WebP/APNG en ARM11 y la politica de descarga contra el CDN real.

### D.C Vistas previas

1. **Declarar `blurHash = 12` (string) en `Messaging.proto`** ANTES de nada: sin el campo, `prost` descarta el valor al decodificar y `text_and_att` guarda un puntero re-codificado que ya no lo contiene. Es seguro para `MAX_POINTER`: ~30 bytes. NO declarar `incrementalMac`/`thumbnail` (C.3). `caption=11` si se quiere.
2. **Marcador instantaneo:** decodificar el blurHash (arriba) a 32x24 (o `width:height` reducido) en el momento de dibujar la burbuja; sin red. Es el unico "preview" de coste cero real. Con la miniatura real (descarga completa) debajo.
3. **Descarga automatica con las reglas de Signal:** (a) solo hilos de confianza (A, D.A.4), (b) tope por tamano CIFRADO calculado con la formula de C.4 (<= 100 KiB siempre; hasta ~400 KiB solo si el usuario activa "fotos automaticas" y con cola serie), (c) comprobar `Content-Length == cifrado esperado` ANTES de leer el cuerpo y cortar si difiere, (d) volver a aplicar el tope de pixeles con las dimensiones REALES de la cabecera JPEG/PNG/WebP antes de decodificar (el puntero declara `width/height` pero esos valores no estan autenticados por nada hasta que el blob se descifra: un puntero con 100x100 puede esconder 16 MP y congelar la UI ~7 s [inferido: 0.43 us/pixel]), (e) cola serie, un hilo, maximo 12 imagenes por apertura de chat y pausa si el usuario escribe.
4. **Cache:** clave por `digest` (hecho) para adjuntos de mensaje. Para stickers "precargar siempre", clave por `(packId, stickerId)` SOLO cuando el contenido se descarga por la ruta del pack (autenticada con `packKey`), porque `packId/stickerId` de un mensaje los afirma el remitente (ver E4).
5. **Presupuesto de una apertura de chat con 12 fotos de 100 KiB:** red ~12 handshakes TLS (~1 s c/u) + descifrado 12 x 0.1 s + decodificacion 12 x ~0.3 s = ~16 s en segundo plano; con fotos de 400 KiB: ~35 s. Por eso el tope de 12 y la cola serie. [inferido]

### D.D Seguridad que anaden las tres funciones y mitigaciones

| Riesgo | Detalle | Mitigacion |
|---|---|---|
| Parsers de imagenes de terceros | JPEG (`jpeg-decoder` vendorizado), PNG (`png`), WebP (`image-webp`, Rust seguro) decodifican datos de un remitente | solo desde hilos de confianza; limites de bytes y de pixeles REALES; sin `unsafe` en los decoders; fuzz ya existente en `tresigma-core/fuzz` ampliable a decode |
| Congelacion/DoS por imagen declarada pequena | `width/height` del puntero no son confiables | releer cabecera, tope de pixeles de autodescarga distinto al de "abrir a mano" (D.C.3.d) |
| Descarga masiva por spam | un desconocido manda 12 fotos y fuerza 12 conexiones | control de confianza + tope por apertura + `tries` acotado |
| Fuga de IP/hora al CDN | el CDN de Signal ve nuestra IP y cuando leemos (ya la ve para cualquier adjunto) | misma exposicion que un Signal oficial; reducir a hilos de confianza y a lo pedido |
| Almacenar miniaturas en SD | las miniaturas descifradas viven en `EncStorage` | cifrado por fichero ya existente (docs/encrypted-storage.md); borrarlas con el mensaje (efimeros/borrados, feature-parity P0) |
| Sobrescritura del perfil propio | `PUT /v1/profile` sin avatar borra el del servidor | no implementar escritura de perfil (A.6) |
| Clave de perfil enviada a desconocidos | enviar `profileKey` en un `DataMessage` revela nombre/foto al destinatario | solo a hilos con profile sharing (regla de Android); por defecto desactivado |
| Persistencia de flags del cable | bit 30 de `flags` convierte un adjunto en "sticker" | enmascarar `flags & 0b1011` al guardar adjuntos de `attachments[]` (E1) |
| Caducidad de la CA pineada | solo se fija la raiz RSA de Signal (valida hasta 2032-01-24); libsignal ya trae raices Ed25519 (2026-06-16) y ML-DSA-87 con interruptores `ExpireRsaRoot` | seguir la rotacion; la consola exige suites ECDHE-RSA por la raiz RSA (tls.c:72). [verificado en codigo/fuente: LS:rust/net/src/certs.rs; tresigma/src/tls.c:72-73] |

---

## E. Discrepancias con las ramas en curso

`feat/groups` ya esta en `master` (revisado ahi). `feat/stickers-webp` (`5c78df9`, y `7d47919` para el decodificador WebP) esta pendiente.

Verificado correcto:
- Derivacion del identificador de grupo: `GroupSecretParams::derive_from_master_key` con `Sho("Signal_ZKGroup_20200424_GroupMasterKey_GroupSecretParams_DeriveFromMasterKey")` y los PRIMEROS 32 bytes exprimidos. [verificado en codigo/fuente: LS:rust/zkgroup/src/api/groups/group_params.rs:66-72; tresigma-core/src/group.rs `group_id`]
- La clave de perfil de un mensaje de grupo es la del REMITENTE (no la del grupo): `receive.rs` la asocia a `sender`. [verificado en codigo/fuente: And:jobs/PushGroupSendJob.java (`withProfileKey`); tresigma-core/src/receive.rs:199-200]
- El E.164 del certificado de remitente solo existe con certificados `ACI_AND_E164` (ver A.2): usarlo como ultimo recurso es coherente; cuidar que no se registre (la rama dice que no).
- Campos del proto de sticker (`DataMessage.sticker = 11`, 1..5) y del puntero. [verificado en codigo/fuente: And:...SignalService.proto]
- Proto del repo para `Request.Type` (KEYS=5, CONTACTS=1...). [verificado en codigo/fuente: And:...SignalService.proto]

Discrepancias (de mas a menos importante):

| N.o | Rama | Supuesto del codigo | Realidad verificada | Accion |
|---|---|---|---|---|
| E1 | stickers | `STICKER_FLAG = 1<<30` marca "sticker" en el puntero guardado; `text_and_att` guarda `d.attachments.first().encode_to_vec()` SIN limpiar `flags` | el cable es controlado por el remitente: un adjunto normal con el bit 30 se trata como `Kind::Sticker` (otra politica, otra decodificacion). Signal define solo 1, 2 y 8 | `flags &= 1\|2\|8` antes de guardar adjuntos normales; poner el bit solo en `attach::sticker()`. [verificado en codigo/fuente: And:...SignalService.proto `Flags`; stickers-webp:tresigma-core/src/receive.rs:151-156 `text_and_att`] |
| E2 | stickers (auto previews) | politica propia: stickers <= 400 000 B, imagenes <= 1 536 000 B y <= 2.1 MP, para cualquier remitente | Signal: <= 100 KiB cifrado siempre, lo demas por ajuste, y solo conversacion de confianza | anadir control de confianza (D.A.4) y bajar el tope "siempre" a 100 KiB cifrados. [verificado en codigo/fuente: And:util/AttachmentUtil.kt; iOS:AutoDownloadPolicy.swift; stickers-webp:tresigma-core/src/thumbs.rs `policy`] |
| E3 | stickers | `policy()` usa `p.size`, `p.width`, `p.height` del puntero | son afirmaciones del remitente, no autenticadas hasta descifrar | recalcular con la cabecera real de la imagen y con la longitud cifrada esperada (C.4, D.C.3) |
| E4 | stickers | cache de miniaturas por `digest` | cada reenvio de un sticker es una subida nueva (digest nuevo) -> fallo de cache; claves `(packId, stickerId)` no son fiables si salen del mensaje | usar `(packId,stickerId)` solo para descargas por la ruta del pack (D.C.4). [verificado en codigo/fuente: And:jobs/PushSendJob.kt:398-421] |
| E5 | stickers | `attach::sticker()` acepta cualquier `Sticker` con `data` y 16 caracteres de `emoji` | Android exige `packId`, `packKey`, `stickerId` y `data`, y filtra el emoji (`EmojiUtil.isEmoji`) | exigir los cuatro campos (con tamanos 16 y 32); para el emoji, quitar controles y limitar a 1 grafema. [verificado en codigo/fuente: And:messages/DataMessageProcessor.kt:1802-1822] |
| E6 | stickers | WebP animado (primer fotograma) | los animados de Signal son APNG (`image/png`); un APNG decodificado por `png` no debe dar error ni tomar el fotograma equivocado | anadir APNG real a las pruebas y fijar `MAX_PIXELS` para PNG de sticker. [verificado en codigo/fuente: Desk:sticker-creator/src/util/processImage.ts] [inferido: el comportamiento exacto de `png` 0.18 con APNG] |
| E7 | master | `attach::path` admite `/` y `.` sin codificar en `cdnKey` | Android codifica con `URLEncoder`; las claves reales son Base64-URL de 15 B sin relleno (20 caracteres `[A-Za-z0-9_-]`) | restringir el alfabeto a `[A-Za-z0-9_-]`; NO imponer longitud 20 (solo se ha visto un generador del servidor; confirmar en hardware, [inferido] para cdn3/TUS). [verificado en codigo/fuente: And:PushServiceSocket.java:405; Srv:attachments/AttachmentUtil.java `generateAttachmentKey`] |
| E8 | master | descarga con `Http` HTTP/1.0 sin `Range`; exige 200 | Android usa 416/`Range` al reanudar (que siga redirecciones es [inferido]); nunca se ha probado el CDN real con HTTP/1.0 | si falla, cambiar a HTTP/1.1 + `Connection: close` (y `Accept-Encoding: identity`); probar en hardware. [inferido] |
| E9 | master | `prof_step` cierra el perfil (`fetched=true`) en cualquier 200 | 200 con campos nulos = version no encontrada (A.3) | no cerrar si `name` y `avatar` son nulos a la vez; reintentar con retroceso (D.A.2) |
| E10 | master | `Messaging.proto` sin `blurHash` | el valor se pierde en el re-encode (C.1) | declararlo (D.C.1) |
| E11 | master | el contacts sync solo da nombres; sus bytes de avatar se saltan | llevan la foto de la agenda del telefono (A.2, D.A.5); y el tope de 4 MiB puede hacer fallar todo | usar o al menos medir el tamano real del blob |

---

## F. Que se puede verificar sin hardware y que no

| Tema | Sin hardware (sim_net/tests) | Solo en consola real con cuenta real |
|---|---|---|
| Ruta de avatar con `==`, tope, `bad tag`, 302/404 | si | respuesta real del CDN, redirecciones, HTTP/1.0 |
| Nombres: `200 name=false` y reintentos | si | si el servidor devuelve realmente nulos para una clave concreta |
| BlurHash (vector de C.2) | si (determinista) | calidad visual en la pantalla 400x240 |
| Sticker/APNG/WebP | fixtures reales + fuzz | tiempos en ARM11, memoria real |
| Politica de autodescarga y confianza | si | impacto en bateria/tiempo |
| Contacts sync con fotos | si (blob sintetico) | tamano real del blob de la agenda del usuario |
| `Range`/prefijos | no (no se ha contactado) | solo con permiso explicito; no recomendado (C.3) |
| Perfil v2 / TLS 1.3 | no | cuando Signal lo active |

---

## G. Fuentes leidas

Signal-Android `main` (protos `SignalService.proto`, `Provisioning.proto`, `StorageService.proto`, `StickerResources.proto`; `ProfileCipher*`, `AttachmentCipher*`, `IncrementalMac*`, `PushServiceSocket`, `SignalServiceMessageSender`, `RetrieveProfileAvatarJob`, `AvatarHelper`, `AvatarRenderer`, `AttachmentDownloadJob`, `AttachmentUtil`, `DataMessageProcessor`, `PushSendJob`, `RecipientUtil`, `MultiDeviceContactUpdateJob`, `DeviceContactsWriter`, `ProfileAvatarUrl`, `ProfileServiceV2`, `lib/blurhash`, `SignalServiceNetworkAccess`), Signal-Server `main` (`ProfileController`, `VersionedProfileResponse`, `BaseProfileResponse`, `OptionalAccess`, `ProfileHelper`, `StickerController`, `AttachmentControllerV4`, `AttachmentUtil`), Signal-iOS `main` (`OWSProfileManager`, `AutoDownloadPolicy`, `BlurHash`, `ReferencedAttachment`, `IncrementalMacLimiter`), Signal-Desktop `main` (`Crypto.node.ts`, `scaleImageToLevel`, `processImageFile`, `profileAvatarUrl`, `sticker-creator`, `imageToBlurHash`), `vendor/libsignal` (`account-keys`, `zkgroup`, `protocol/incremental_mac.rs`, `net/chat/src/grpc/profiles`, `net/src/certs.rs`), woltapp/blurhash `Algorithm.md`, y de este repo `engine.rs`, `receive.rs`, `profile.rs`, `attach.rs`, `store.rs`, `tresigma-media`, `docs/*`, `feat/stickers-webp`.
