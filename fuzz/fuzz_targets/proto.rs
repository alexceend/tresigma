#![no_main]
use libfuzzer_sys::fuzz_target;

use prost::Message;
use tresigma_core::proto::*;
// Raw protobuf decode of every message type that carries peer-controlled bytes, plus a re-encode (must not panic).
fuzz_target!(|d: &[u8]| {
    let _ = WebSocketMessage::decode(d).map(|m| m.encode_to_vec());
    let _ = Envelope::decode(d).map(|m| m.encode_to_vec());
    let _ = Content::decode(d).map(|m| m.encode_to_vec());
    let _ = DataMessage::decode(d).map(|m| m.encode_to_vec());
    let _ = SyncMessage::decode(d).map(|m| m.encode_to_vec());
    let _ = AttachmentPointer::decode(d).map(|m| m.encode_to_vec());
    let _ = ContactDetails::decode(d);
    let _ = GroupContextV2::decode(d);
});
