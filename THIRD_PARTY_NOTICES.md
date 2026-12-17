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
| faad2 (tresigma-audio/third_party) | GPL-2.0-or-later (cabeceras: "version 2 ... or any later version") | verificado; compatible con AGPLv3 (GPL-2.0-or-later se puede combinar bajo GPLv3/AGPLv3) |
| jpeg-decoder 0.3.2 (tresigma-media/third_party, PARCHEADO una linea en worker/mod.rs) | MIT OR Apache-2.0 | por verificar; documentar la modificacion |
| minimp3 | CC0 | por verificar |
| libopus 1.5.2 | BSD-3-Clause | por verificar |
| mbedtls 2.28.8 (portlib devkitPro) | Apache-2.0 o GPL-2.0-or-later | por verificar; Apache-2.0 es compatible con AGPLv3 (GPL-2.0-or-later se puede combinar bajo GPLv3/AGPLv3) |
| ctru-rs / libctru (git) | por verificar | por verificar |
| qrcode, prost, RustCrypto, etc. | MIT/Apache-2.0 (tipico) | por verificar con `cargo license`/`cargo deny` |

Las filas "por verificar" no se han comprobado contra los ficheros de licencia reales.
