# tresigma: licencia y avisos de terceros

Codigo propio de tresigma: GPL-3.0-or-later (ver `LICENSE`).

## Aviso importante sobre libsignal (AGPL)
El binario enlaza `libsignal` (vendor/libsignal, tag v0.109.3), licencia **AGPL-3.0-only**
(verificado en vendor/libsignal/Cargo.toml). GPLv3 y AGPLv3 pueden combinarse (seccion 13 de ambas),
pero la parte AGPL conserva sus terminos: el codigo fuente completo correspondiente al binario debe
ofrecerse a quien lo reciba. Para evitar ambiguedad, plantear licenciar la app en AGPL-3.0-or-later
(como hace Molly). Decision pendiente del propietario. No es asesoramiento legal.

## Componentes
| Componente | Licencia | Estado |
|---|---|---|
| libsignal (vendor/) | AGPL-3.0-only | verificado |
| faad2 (tresigma-audio/third_party) | GPL-2.0-or-later (cabeceras: "version 2 ... or any later version") | verificado; compatible con GPLv3 |
| jpeg-decoder 0.3.2 (tresigma-media/third_party, PARCHEADO una linea en worker/mod.rs) | MIT OR Apache-2.0 | por verificar; documentar la modificacion |
| minimp3 | CC0 | por verificar |
| libopus 1.5.2 | BSD-3-Clause | por verificar |
| mbedtls 2.28.8 (portlib devkitPro) | Apache-2.0 o GPL-2.0-or-later | por verificar; Apache-2.0 es compatible con GPLv3 |
| ctru-rs / libctru (git) | por verificar | por verificar |
| qrcode, prost, RustCrypto, etc. | MIT/Apache-2.0 (tipico) | por verificar con `cargo license`/`cargo deny` |

Las filas "por verificar" no se han comprobado contra los ficheros de licencia reales.
