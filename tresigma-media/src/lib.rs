//! Signal attachment support for the 3DS: AES-256-CBC+HMAC-SHA256 attachment cipher and
//! bounded-RAM image decode (JPEG with DCT downscale, PNG streamed row by row, WebP) to RGB888.
pub mod blurhash;
mod cipher;
mod decode;
pub use cipher::{decrypt_in_place, digest, encrypt, MAX_ATTACHMENT};
pub use decode::{decode, decode_over, dimensions, Rgb, Target, BG, MAX_PIXELS, MAX_PIXELS_BUFFERED, MAX_PIXELS_WEBP, MAX_PIXELS_WEBP_ANIM};

#[derive(Debug, PartialEq)]
pub enum Error {
    /// Download/ciphertext bigger than `MAX_ATTACHMENT`.
    TooLarge,
    BadKey,
    TooShort,
    BadMac,
    BadDigest,
    BadPadding,
    /// Pointer `size` larger than the decrypted payload.
    BadSize,
    /// Image dimensions beyond the pixel caps.
    TooManyPixels(u32, u32),
    /// GIF/CMYK/16-bit JPEG etc.
    Unsupported(&'static str),
    Corrupt(String),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for Error {}
