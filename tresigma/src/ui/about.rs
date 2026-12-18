//! "Acerca de": identity, licence, source offer and third-party notices (AGPL-3.0 s13 asks for the source offer in the app).
use super::gfx::wrap;

/// SOURCE OFFER: where the corresponding source of THIS build is published. PLACEHOLDER: set the real URL before a public release
/// (`scripts/check-release.sh` does not know it yet). Nothing else in the code needs to change.
pub const SOURCE_URL: &str = "https://example.invalid/tresigma/source"; // TODO(release): real URL
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Short git hash baked at build time by build.rs ("unknown" outside a git checkout); no network involved.
pub const GIT: &str = env!("TRESIGMA_GIT");
const NOTICES: &str = include_str!("notices.txt");

pub fn title() -> String { format!("tresigma {VERSION} ({GIT})") }

/// Scrollable body, already wrapped to `maxw` pixels.
pub fn body(maxw: i32) -> Vec<String> {
    let text = format!(
        "Cliente NO OFICIAL de terceros, compatible con el protocolo de Signal. No esta afiliado, respaldado ni patrocinado por Signal Messenger LLC ni la Signal Foundation. \"Signal\" es marca de sus titulares.\n\n\
         Licencia: AGPL-3.0-or-later. Programa libre, SIN NINGUNA GARANTIA.\n\
         Fuente: el codigo fuente correspondiente a esta version ({GIT}) esta disponible en {SOURCE_URL}\n\n{NOTICES}");
    wrap(&text, maxw)
}
