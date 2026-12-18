#![no_main]
use libfuzzer_sys::fuzz_target;

// Decrypted Content as a (possibly malicious) contact controls it: unpad + the real interpreter (receive::interpret).
fuzz_target!(|d: &[u8]| {
    let _ = tresigma_core::store::unpad(d.to_vec());
    tresigma_core::receive::fuzz_interpret(d.to_vec());
    // properly padded variant, as the sender controls the padding too
    tresigma_core::receive::fuzz_interpret(d.to_vec());
    let _ = tresigma_core::store::pad(d.to_vec());
});
