# tresigma: licencia y avisos de terceros

Codigo propio de tresigma: **AGPL-3.0-or-later** (ver `LICENSE`, decision del propietario). El paquete reutilizable de llamadas (voxlite) tambien AGPL-3.0-or-later.

## Por que AGPL
El binario enlaza `libsignal` (vendor/libsignal, tag v0.109.3), licencia AGPL-3.0-only (verificado en
vendor/libsignal/Cargo.toml). Licenciar la app como AGPL-3.0-or-later evita cualquier ambiguedad: el
codigo fuente completo correspondiente al binario debe ofrecerse a quien lo reciba. No es asesoramiento legal.

## Componentes
| Componente | Licencia | Estado |
|---|---|---|
| libsignal (vendor/) | AGPL-3.0-only | verificado |
| symphonia 0.6.1 (symphonia, -core, -common, -metadata, -codec-aac, -bundle-mp3, -format-isomp4; crates.io, pinned `=0.6.1`) | MPL-2.0 (file-level copyleft) | verificado en los Cargo.toml de cada crate; ver seccion MPL-2.0 abajo |
| bitflags, bytemuck, lazy_static, log, num-complex, num-traits, regex-lite, smallvec (dependencias de symphonia) | MIT / Apache-2.0 (bytemuck tambien Zlib) | verificado en Cargo.toml |
| jpeg-decoder 0.3.2 (tresigma-media/third_party, PARCHEADO una linea en worker/mod.rs) | MIT OR Apache-2.0 | verificado: `license` de su Cargo.toml + `LICENSE-MIT`/`LICENSE-APACHE` en el directorio. Modificado (una linea): se redistribuye con ese aviso |
| image-webp 0.2.5 (tresigma-media/third_party, PARCHEADO: ver PATCH.md; tablas de particion VP8 acotadas por la entrada) + byteorder-lite 0.1, quick-error 2 | MIT OR Apache-2.0 (todos) | compatible con AGPL-3.0-or-later; `forbid(unsafe_code)` |
| shine (toots/shine @ bc6e189, tresigma-mp3/third_party/shine, voice-note MP3 encoder) | LGPL-2.0-or-later ("Library GPL v2 or any later version", README.md of the project; COPYING = LGPL-2.0). Used under the "or later" option, so static linking into the AGPL-3.0-or-later app is allowed. Unmodified; the build adds `-Wno-error=incompatible-pointer-types` for GCC 14 on newlib ARM. | verificado en README del proyecto (las cabeceras de los .c no llevan aviso) |
| libopus 1.5.2 | BSD-3-Clause | verificado contra el `COPYING` de opus (texto BSD de 3 clausulas). **No esta enlazado en el binario `tresigma`** (solo en los demos `tresigma-audio`/`tresigma-calls`); si se enlaza en el futuro hay que reproducir su aviso |
| mbedtls 2.28.8 (portlib devkitPro) | Apache-2.0 OR GPL-2.0-or-later (a eleccion) | verificado en `/opt/devkitpro/portlibs/3ds/licenses/3ds-mbedtls/LICENSE`. Se usa bajo Apache-2.0 (compatible con AGPLv3) |
| wolfSSL 5.9.4 (solo con la feature `tls-wolfssl`; fuente oficial fijada por SHA-256 en `scripts/build_wolfssl.sh`, ajustes en `tresigma/wolfssl/user_settings.h`, sin modificar) | GPL-3.0-or-later (o licencia comercial) | verificado: cabeceras y `COPYING`/`LICENSING` del arbol fuente descargado. GPLv3 s13 permite combinarlo con AGPL-3.0; el binario resultante se distribuye bajo AGPL-3.0-or-later con el codigo fuente de ambos. Si se activa por defecto, mbedtls deja de enlazarse en esa build (los dos backends nunca van a la vez) |
| ctru-rs, ctru-sys (git, 6c51d775) | Zlib | verificado en `cargo metadata`. libctru (C, devkitPro): zlib segun su proyecto; el fichero de licencia no esta en la instalacion local, no verificado aqui |
| Resto de crates de `tresigma` (~230, `cargo metadata --filter-platform armv6k-nintendo-3ds`) | MIT / Apache-2.0 (la gran mayoria), mas: BSD-3-Clause (curve25519-dalek, x25519-dalek, subtle; bindgen/doxygen-rs solo en compilacion), ISC (libloading, compilacion), Zlib (foldhash, zlib-rs), Unicode-3.0 (unicode-ident), 0BSD OR MIT OR Apache-2.0 (adler2), **MPL-2.0 tambien en hpke-rs y hpke-rs-crypto** (dependencias de libsignal, ademas de symphonia), AGPL-3.0-only (crates de libsignal: core, debug, protocol, poksho, signal-crypto, spqr) | verificado: campo `license` de cada paquete resuelto; ninguno sin licencia |

Todas las filas se han contrastado (2026-12-18) con los `Cargo.toml`/ficheros de licencia reales, salvo lo indicado como "no verificado". La app muestra un resumen en la pantalla Acerca de (`tresigma/src/ui/about.rs`, `SOURCE_URL`).

## symphonia (MPL-2.0)
Los decodificadores de AAC-LC, MP3 y el demuxer MP4 (antes faad2, minimp3 y `m4a.rs`) son symphonia 0.6.1, usado sin modificar desde crates.io
a traves de `tresigma-dec`. Los ficheros de symphonia siguen bajo MPL-2.0; el resto de tresigma es AGPL-3.0-or-later. La MPL-2.0 (s3.3) permite
combinarlos en una "Larger Work" bajo AGPL; los crates llevan el texto MPL estandar, sin la marca "Incompatible With Secondary Licenses".
- Aviso de copyright: Copyright (c) Philip Deljanov and the Symphonia contributors; licencia en cada crate (`LICENSE`).
- Codigo fuente (MPL-2.0 s3.2): https://github.com/pdeljanov/Symphonia (tag v0.6.1) o los tarballs de crates.io `symphonia*-0.6.1`;
  la version exacta esta fijada en `tresigma/Cargo.lock` y `tresigma-audio/Cargo.lock`. Quien reciba el `.3dsx` puede pedir esas fuentes
  (no hay modificaciones nuestras en ficheros MPL).
- Texto de la licencia: https://www.mozilla.org/MPL/2.0/
