#![no_main]
use libfuzzer_sys::fuzz_target;
use tresigma_core::wire::{fields, parse_frame, Reasm};

// WebSocket frame parser + reassembly + protobuf field parser. Must never panic, and every accepted length is bounded.
// Run on 32-bit too (cargo fuzz run --target i686-unknown-linux-gnu wire) so usize truncation bugs are reachable.
fuzz_target!(|d: &[u8]| {
    let _ = fields(d);
    let mut r = Reasm::default();
    let mut rest = d;
    while let Ok(Some(f)) = parse_frame(rest) {
        assert!(f.payload.len() <= tresigma_core::wire::MAX_FRAME && f.used <= rest.len());
        rest = &rest[f.used..];
        if f.op < 3 { let _ = r.feed(f); }
    }
});
