#![no_main]
use libfuzzer_sys::fuzz_target;

use tresigma_media::*;
// Attachment cipher. (1) raw bytes: must reject (digest/MAC), never panic. (2) bytes as PLAINTEXT sealed with a key the peer
// chose: gets past digest+MAC, so the padding/size logic runs.
fuzz_target!(|d: &[u8]| {
    let key = [7u8; 64];
    let mut b = d.to_vec();
    let _ = decrypt_in_place(&mut b, &key, &digest(d), d.len() as u32);
    let (sz, plain) = match d.split_first_chunk::<4>() { Some((s, p)) => (u32::from_be_bytes(*s), p), None => return };
    let blob = encrypt(plain, &key, [1u8; 16]);
    let mut b = blob.clone();
    if decrypt_in_place(&mut b, &key, &digest(&blob), sz).is_ok() { assert_eq!(b.len(), sz as usize); assert!(sz as usize <= plain.len()); }
    // tamper one byte: must never decrypt
    if !blob.is_empty() { let mut t = blob.clone(); let i = sz as usize % t.len(); t[i] ^= 1; assert!(decrypt_in_place(&mut t, &key, &digest(&blob), sz).is_err()); }
});
