#![no_main]
use libfuzzer_sys::fuzz_target;

use tresigma_core::profile::*;
// Profile name decrypt/unpad (peer-chosen profile key + server-supplied ciphertext) and the stored Contact record.
fuzz_target!(|d: &[u8]| {
    let key = [9u8; 32];
    let _ = gcm_open(&key, d);
    // sealed with the same key: gets past the GCM tag, so name split/unpad/UTF-8 handling runs
    let nonce = [3u8; 12];
    let sealed = gcm_seal(&key, nonce, d);
    let _ = gcm_open(&key, &sealed).map(|p| assert_eq!(p, d));
    let _ = open_name(&key, &String::from_utf8_lossy(d));
    let b64 = |b: &[u8]| { const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; let mut s = String::new(); for c in b.chunks(3) { let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32; for i in 0..4 { if i <= c.len() { s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char) } else { s.push('=') } } } s };
    let _ = open_name(&key, &b64(&sealed));
    if let Some(c) = Contact::decode(d) { let _ = Contact::decode(&c.encode()).expect("roundtrip"); let _ = c.display(); }
    let _ = valid_avatar_path(&String::from_utf8_lossy(d));
    let _ = uuid_bytes(&String::from_utf8_lossy(d));
});
