# Cadena de suministro y publicacion de releases

Estado a 2026-12-18 (rama `feat/release-blockers-b`). Cierra la parte de herramientas de P0-5 / R-9 de `docs/release-readiness.md`; el build reproducible en dos maquinas y `scripts/release.sh` siguen pendientes.

## 1. Que se ejecuta y que resultado dio

Herramientas instaladas fuera del repo: `cargo install --locked --root <scratch> cargo-deny cargo-audit cargo-fuzz cargo-cyclonedx`. Base de avisos RustSec cargada: 1662 avisos (descargada el 2026-12-18).

| Comprobacion | Donde | Resultado |
|---|---|---|
| `cargo audit` | tresigma, -audio, -calls, -core, -dec, -media, -mp3, phase0/rust, fuzz | **0 vulnerabilidades, 0 yanked.** 1 aviso `unmaintained`: `proc-macro-error2 2.0.1` (RUSTSEC-2026-0173, 2026-06-07) en tresigma, tresigma-core, phase0/rust y fuzz |
| `cargo deny check` (`deny.toml`) | las 8 carpetas con `Cargo.lock` de la app + fuzz | advisories/bans/licenses/sources `ok` en todas. Solo avisos `duplicate` (rand 0.8/0.9, rand_core, syn, itertools...) que vienen de libsignal y de RustCrypto |

Detalle del aviso: `proc-macro-error2` lo trae `hax-lib-macros` (libsignal). Es una macro procedural de **tiempo de compilacion**: no entra en el `.3dsx`. No hay version corregida (el crate esta abandonado); la salida correcta es que libsignal cambie `hax-lib`. **No se ha silenciado**: `cargo audit` lo sigue mostrando (aviso, no fallo) y `cargo deny` (version 0.22.3, politica por defecto) no lo reporta como fallo; no se investigo el motivo exacto. Revisarlo al subir libsignal.

Cambios en `deny.toml` / manifiestos hechos para que la herramienta pase **sin esconder nada**:
- `tresigma-audio` y `tresigma-calls` no declaraban `license` (error `unlicensed`); se anadio `AGPL-3.0-or-later`.
- `libfuzzer-sys` (solo en `fuzz/`, nunca enlazado en la app) es `(MIT OR Apache-2.0) AND NCSA`: excepcion explicita de NCSA solo para ese crate.
- `check-release.sh` ahora **exige** `cargo-deny` y `cargo-audit` (falla con una pista de instalacion si faltan, antes se saltaban) y los ejecuta en cada lockfile; `cargo audit --deny yanked` hace fallar los crates retirados y las vulnerabilidades.

Pendiente / no verificado: `cargo deny` se ejecuto con `targets = armv6k-nintendo-3ds` (lo que se enlaza). No se ha ejecutado contra `x86_64` de host por separado.

## 2. Fuentes C y binarios fuera de Cargo (no los ve ningun escaner)

| Componente | Version | Origen | Verificacion |
|---|---|---|---|
| shine (encoder MP3) | toots/shine `bc6e189` | `tresigma-mp3/third_party/shine` | SHA-256 de cada fichero en `scripts/vendor-checksums.txt`, comprobado por `fetch-vendor.sh` y `check-release.sh` |
| jpeg-decoder 0.3.2 parcheado, image-webp 0.2.5 parcheado | | `tresigma-media/third_party` | idem (el diff contra upstream no se regenero aqui) |
| CA raiz fijada, `tls.c` | | `tresigma/signal_root_ca.der`, `tresigma/src/tls.c` | idem |
| libsignal | v0.109.3 `ed4fb2a9...` | `vendor/` (clonado por `fetch-vendor.sh`) | commit y arbol limpio verificados por `fetch-vendor.sh` |
| libopus | 1.5.2 | tarball de xiph, solo `tresigma-audio` (no entra en el `.3dsx` de la app) | `build_opus.sh` verifica SHA-256 `65c1d2f7...7ce1` (de `https://downloads.xiph.org/releases/opus/SHA256SUMS.txt`, leido el 2026-12-18; viene del mismo servidor que el tarball, asi que protege de corrupcion y de un cambio posterior, no de un servidor ya comprometido) |
| mbedtls | 2.28.8-1 (paquete `3ds-mbedtls`) | portlib devkitPro binario | **sin hash**; version anotada, no verificada |
| libctru | 2.7.1-1 | paquete devkitPro | **sin hash** |
| devkitARM | r68-1 (gcc 16.1.0, newlib 4.6.0.20260123-5) | paquete devkitPro | **sin hash** |

Sin hash significa: quien reconstruya depende de que pacman de devkitPro sirva los mismos binarios. Mitigacion propuesta (no hecha): fijar versiones con `dkp-pacman -S pkg=ver` y guardar `pacman -Q` + `sha256sum` de los `.a` en el release.

## 3. SBOM

`scripts/sbom.sh` genera CycloneDX 1.5 JSON por crate en `docs/sbom/<crate>.cdx.json` (grafo de `--target armv6k-nintendo-3ds`, sin `serialNumber`/`timestamp` para que los diffs sean estables). Las filas C de la seccion 2 hay que anadirlas a mano al publicar; cargo no las conoce.

## 4. Publicar un release

1. En un arbol limpio y en el commit etiquetado: `scripts/check-release.sh` (incluye FFI, vendor, deny, audit y el escaneo del ELF).
2. `cd tresigma && cargo +nightly 3ds build --release --locked` -> `tresigma.3dsx`.
3. Hashes: `sha256sum tresigma.3dsx tresigma-<version>-source.tar.gz > SHA256SUMS`. Publicar `SHA256SUMS` **en la pagina del release y en el README del repositorio**, no solo junto al binario.
4. Firmar (la clave privada **no** va al repositorio; se guarda fuera, cifrada, con copia offline):
   - minisign: `minisign -G` una vez (genera el par; publicar `minisign.pub` en el README) y por release `minisign -Sm SHA256SUMS` -> `SHA256SUMS.minisig`. Verificar: `minisign -Vm SHA256SUMS -p minisign.pub`.
   - o ssh: `ssh-keygen -Y sign -f ~/.ssh/release_ed25519 -n tresigma-release SHA256SUMS` -> `SHA256SUMS.sig`. Verificar: `ssh-keygen -Y verify -f allowed_signers -I release@tresigma -n tresigma-release -s SHA256SUMS.sig < SHA256SUMS` (con `allowed_signers` = `release@tresigma <clave publica>`, tambien publicada en el README).
5. Etiqueta git firmada: `git tag -s vX.Y.Z` (o `-u` con la clave ssh y `gpg.format=ssh`).
6. Adjuntar los SBOM de `docs/sbom/` y `THIRD_PARTY_NOTICES.md` + `LICENSE`.
7. Sin canal de actualizacion automatico: el usuario compara el hash a mano.

Limite: la firma prueba quien publico, no que el binario sea reproducible desde el codigo (R-9, pendiente).

## 5. Fuzzing

`scripts/fuzz.sh [segundos] [target...]` (necesita nightly y `cargo-fuzz`). El workspace `fuzz/` esta fuera del workspace de la app: la app no depende de el, asi que `cargo 3ds build --release --locked` y `check-release.sh` no lo ven (el feature `fuzzing` de `tresigma-core` solo lo activa `fuzz/`). Resultados de las ejecuciones: ver el informe del commit y `docs/release-readiness.md` 2.2.
