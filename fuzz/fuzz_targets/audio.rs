#![no_main]
use libfuzzer_sys::fuzz_target;

// Voice-note decoder (symphonia AAC-LC ADTS / M4A / MP3) on peer-controlled bytes, with the app's input/output caps.
fuzz_target!(|d: &[u8]| {
    for ext in ["aac", "m4a", "mp3"] {
        if let Ok(mut dec) = tresigma_dec::Decoder::new(d.to_vec(), ext) {
            let mut out = Vec::new();
            for _ in 0..64 { out.clear(); match dec.next(&mut out) { Ok(true) => {}, _ => break } }
        }
    }
});
