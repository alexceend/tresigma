#![no_main]
use libfuzzer_sys::fuzz_target;

use tresigma_media::{decode, decode_over, dimensions, Target};
// png decoder (peer-controlled image bytes). Output size must respect the target box; the magic is forced so mutation
// effort goes into the codec, not the sniffing.
fuzz_target!(|d: &[u8]| {
    let pre: &[u8] = &[0x89, 0x50, 0x4E, 0x47];
    let v: Vec<u8> = if d.starts_with(pre) { d.to_vec() } else { [pre, d].concat() };
    let _ = dimensions(&v);
    if let Ok(r) = decode(&v, Target::Fit(400, 240)) { assert!(r.w <= 400 && r.h <= 240 && r.data.len() == r.w as usize * r.h as usize * 3); }
    if let Ok(r) = decode_over(&v, Target::Cover(64, 64), [1, 2, 3]) { assert!(r.w <= 64 && r.h <= 64 && r.data.len() == r.w as usize * r.h as usize * 3); }
});
