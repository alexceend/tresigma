//! Call fallback (no media): what an incoming `CallMessage` / sync `CallEvent` means for the chat history, and the
//! Hangup/Busy reply. Semantics from RingRTC (call_manager.rs:1339 callee hangs up with `Hangup::Normal`; busy = `Busy`)
//! and libsignal-service-rs e4b545d SignalService.proto:123-186 (CallMessage) / :711 (CallEvent).
pub use crate::proto::call_message::{hangup, offer};
use crate::proto::{call_message::{Busy, Hangup}, sync_message::call_event as ce, CallMessage, Content};
use prost::Message as _;

/// An offer older than this is a missed call, not a ringing one (RingRTC drops stale offers; exact limit unverified).
pub const OFFER_TTL_MS: u64 = 60_000;

/// History entry kind, stored in the message flags (values 1..=7, 0 = plain text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CallState {
    /// Offer seen, nothing answered yet (auto-decline off: it rings on the phone).
    Ringing = 1,
    /// We hung up on it (auto-decline).
    Declined = 2,
    Missed = 3,
    /// Picked up on another device.
    Answered = 4,
    Outgoing = 5,
    OutgoingMissed = 6,
}

impl CallState {
    pub fn from_bits(b: u8) -> Option<Self> {
        use CallState::*;
        [Ringing, Declined, Missed, Answered, Outgoing, OutgoingMissed].into_iter().find(|s| *s as u8 == b)
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Ringing => "Llamada entrante",
            Self::Declined => "Llamada rechazada",
            Self::Missed => "Llamada perdida",
            Self::Answered => "Llamada atendida en otro dispositivo",
            Self::Outgoing => "Llamada saliente",
            Self::OutgoingMissed => "Llamada saliente sin respuesta",
        }
    }
    pub fn outgoing(self) -> bool { matches!(self, Self::Outgoing | Self::OutgoingMissed) }
}

/// Unpadded `Content{CallMessage{Hangup}}`. Decline = `Normal` (what a RingRTC callee sends); `deviceId` is only meaningful
/// for the *OnAnotherDevice types that a caller propagates, and Android/iOS send 0 for Normal.
pub fn hangup_content(call_id: u64, ty: hangup::Type, our_device: u32) -> Vec<u8> {
    let device_id = (ty != hangup::Type::HangupNormal).then_some(our_device);
    Content { call_message: Some(CallMessage { hangup: Some(Hangup { id: Some(call_id), r#type: Some(ty as i32), device_id }), ..Default::default() }), ..Default::default() }.encode_to_vec()
}

/// Unpadded `Content{CallMessage{Busy}}`.
pub fn busy_content(call_id: u64) -> Vec<u8> {
    Content { call_message: Some(CallMessage { busy: Some(Busy { id: Some(call_id) }), ..Default::default() }), ..Default::default() }.encode_to_vec()
}

/// Map a sync `CallEvent` (our phone telling us how a 1:1 audio/video call ended) to a history state.
/// `None` = not a 1:1 call, or an event that does not change history (DELETE, OBSERVED).
pub fn from_sync(e: &crate::proto::sync_message::CallEvent) -> Option<CallState> {
    if !matches!(ce::Type::try_from(e.r#type?).ok()?, ce::Type::AudioCall | ce::Type::VideoCall) { return None; }
    let out = match ce::Direction::try_from(e.direction?).ok()? { ce::Direction::Incoming => false, ce::Direction::Outgoing => true, _ => return None };
    let ok = match ce::Event::try_from(e.event?).ok()? { ce::Event::Accepted => true, ce::Event::NotAccepted => false, _ => return None };
    Some(match (out, ok) { (false, true) => CallState::Answered, (false, false) => CallState::Missed, (true, true) => CallState::Outgoing, (true, false) => CallState::OutgoingMissed })
}

/// How a `Hangup` from the caller changes an existing incoming entry.
pub fn after_hangup(ty: hangup::Type) -> CallState {
    match ty {
        hangup::Type::HangupNormal | hangup::Type::HangupNeedPermission => CallState::Missed, // caller gave up before anyone answered
        hangup::Type::HangupAccepted | hangup::Type::HangupBusy => CallState::Answered,
        hangup::Type::HangupDeclined => CallState::Declined,
    }
}
