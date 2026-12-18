#![no_main]
use libfuzzer_sys::fuzz_target;

use prost::Message;
// AttachmentPointer / sticker handling from peer-chosen protobuf: path, host, kind, limits, sticker fields, sniffing.
fuzz_target!(|d: &[u8]| {
    if let Some(p) = tresigma_core::attach::parse(d) {
        let c = tresigma_core::attach::clean(&p);
        let q = tresigma_core::attach::parse(&c).expect("clean re-parses");
        let _ = (tresigma_core::attach::kind(&q), tresigma_core::attach::dur_ms(&q), tresigma_core::attach::bars(d, 40));
        if let Ok(path) = tresigma_core::attach::path(&p) { assert!(path.bytes().all(|c| c.is_ascii_alphanumeric() || b"/_-.".contains(&c)) && !path.contains(".."), "unsafe path {path}"); }
        let _ = tresigma_core::attach::plan(&p);
        let _ = tresigma_core::thumbs::policy(&p, true);
        let _ = tresigma_core::thumbs::policy(&p, false);
        let _ = tresigma_core::thumbs::limits(&p);
        let _ = tresigma_core::thumbs::id(&p);
    }
    if let Ok(m) = tresigma_core::proto::DataMessage::decode(d) { let _ = tresigma_core::attach::sticker(&m); }
    let _ = tresigma_core::attach::sniff(d, "audio/aac");
    let _ = tresigma_core::attach::sniff(d, "");
});
