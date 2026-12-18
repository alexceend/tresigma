#![no_main]
use libfuzzer_sys::fuzz_target;

// BlurHash placeholder string from a peer's AttachmentPointer.
fuzz_target!(|d: &[u8]| {
    let Some((wh, s)) = d.split_first_chunk::<2>() else { return };
    let s = String::from_utf8_lossy(s);
    if let Some(r) = tresigma_media::blurhash::decode(&s, wh[0] as u16, wh[1] as u16) { assert_eq!(r.data.len(), r.w as usize * r.h as usize * 3); }
});
