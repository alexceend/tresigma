#![no_main]
use libfuzzer_sys::fuzz_target;

// HTTP/1.1 response parser of the REST calls and the bounded HTTP/1.0 attachment reader (CDN). Peer: server / CDN bytes.
fuzz_target!(|d: &[u8]| {
    let _ = tresigma_core::flow::parse_response(d, false);
    let _ = tresigma_core::flow::parse_response(d, true);
    let mut h = tresigma_core::attach::Http::new(1 << 16);
    for c in d.chunks(97) { if h.feed(c).is_err() { return; } }
    let _ = h.eof();
    let b = h.into_body();
    assert!(b.len() <= 1 << 16);
});
