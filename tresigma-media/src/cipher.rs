//! Attachment cipher (Signal-Android AttachmentCipherInputStream / libsignal-service-rs attachment_cipher.rs):
//! key = 64 bytes (AES-256 key || HMAC-SHA256 key); blob = IV(16) || AES-CBC-PKCS7 ciphertext || MAC(32);
//! MAC = HMAC(IV||ciphertext); pointer digest = SHA-256 of the whole blob; pointer size = real plaintext length
//! (senders pad the plaintext with zeros to a size bucket).
use crate::Error;
use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// Hard cap on the downloaded (encrypted) blob; the 3DS has ~64 MB and we decrypt in place.
pub const MAX_ATTACHMENT: usize = 4 << 20;

pub fn digest(blob: &[u8]) -> [u8; 32] { Sha256::digest(blob).into() }

fn mac(key: &[u8], body: &[u8]) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    m.update(body);
    m
}

/// Verifies digest + MAC over the whole blob first (encrypt-then-MAC: no unauthenticated data is ever
/// decrypted), then decrypts in place. On success `buf` holds exactly `size` plaintext bytes; on error
/// `buf` is untouched. Peak RAM = the blob itself (no second copy).
/// shortcut: whole blob in RAM (<= MAX_ATTACHMENT), not chunked file I/O; upgrade if the cap is raised past ~8 MB.
pub fn decrypt_in_place(buf: &mut Vec<u8>, key: &[u8], digest_want: &[u8], size: u32) -> Result<(), Error> {
    if key.len() != 64 { return Err(Error::BadKey); }
    if buf.len() > MAX_ATTACHMENT { return Err(Error::TooLarge); }
    if buf.len() < 16 + 16 + 32 { return Err(Error::TooShort); }
    // Digest is mandatory: it binds the pointer (inside the E2E message) to the CDN blob.
    if digest_want.len() != 32 || digest(buf)[..] != *digest_want { return Err(Error::BadDigest); }
    let (aes_key, mac_key) = key.split_at(32);
    let mac_at = buf.len() - 32;
    mac(mac_key, &buf[..mac_at]).verify_slice(&buf[mac_at..]).map_err(|_| Error::BadMac)?;
    if (mac_at - 16) % 16 != 0 { return Err(Error::BadPadding); }
    let (iv, rest) = buf[..mac_at].split_at_mut(16);
    let dec = cbc::Decryptor::<aes::Aes256>::new_from_slices(aes_key, iv).map_err(|_| Error::BadKey)?;
    let n = dec.decrypt_padded::<Pkcs7>(rest).map_err(|_| Error::BadPadding)?.len();
    if (size as usize) > n { return Err(Error::BadSize); }
    buf.copy_within(16..16 + size as usize, 0);
    buf.truncate(size as usize);
    Ok(())
}

/// Test/tooling counterpart (sending images is out of scope on the 3DS).
pub fn encrypt(plain: &[u8], key: &[u8], iv: [u8; 16]) -> Vec<u8> {
    assert_eq!(key.len(), 64);
    let (aes_key, mac_key) = key.split_at(32);
    let mut out = iv.to_vec();
    let mut b = plain.to_vec();
    let n = b.len();
    b.resize(n + 16, 0);
    let ct = cbc::Encryptor::<aes::Aes256>::new_from_slices(aes_key, &iv).unwrap().encrypt_padded::<Pkcs7>(&mut b, n).unwrap();
    out.extend_from_slice(ct);
    let t = mac(mac_key, &out).finalize().into_bytes();
    out.extend_from_slice(&t);
    out
}
