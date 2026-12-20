//! Pure-logic core for tresigma: provisioning crypto, device-name crypto, link request body.
//! Formats follow libsignal-service-rs e4b545d and libsignal v0.109.3 (see docs/linking-protocol.md).
//! No I/O, no network.

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/signalservice.rs"));
}
pub mod groups_pb {
    include!(concat!(env!("OUT_DIR"), "/signal.rs"));
}
pub mod attach;
pub mod call;
pub mod crypt;
pub mod device_name;
pub mod engine;
#[cfg(test)]
mod e2e;
pub mod flow;
pub mod group;
pub mod gtitle;
pub mod storage_svc;
#[cfg(feature = "sim-primary")]
pub mod sim;
#[cfg(feature = "sim-primary")]
pub mod sim_net;
pub mod link;
pub mod provisioning;
pub mod prekeys;
pub mod profile;
pub mod receive;
pub mod send;
pub mod store;
pub mod thumbs;
pub mod upload;
pub mod wire;

#[derive(Debug)]
pub enum Error {
    Protobuf,
    BadKey,
    BadVersion(u8),
    BadBody,
    BadMac,
    BadPadding,
    /// Missing/invalid field in the ProvisionMessage (field name only, never a value).
    BadMessage(&'static str),
    /// HTTP-level failure of the link call (status, short reason).
    Link(u16, &'static str),
    Transport(String),
    Protocol(libsignal_protocol::SignalProtocolError),
    /// Storage medium failure (I/O). Never ack a message when this happens: it will be redelivered.
    Io(String),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
impl From<libsignal_protocol::SignalProtocolError> for Error {
    fn from(e: libsignal_protocol::SignalProtocolError) -> Self {
        Error::Protocol(e)
    }
}

/// Checked u32 -> DeviceId (a server-supplied id above 255 must be an error, not a silent wrap to another device).
pub fn device_id(v: u32) -> Result<libsignal_protocol::DeviceId, String> {
    u8::try_from(v).ok().and_then(|b| libsignal_protocol::DeviceId::new(b).ok()).ok_or_else(|| format!("invalid device id {v}"))
}

/// What the (single) engine thread is doing right now, for a watchdog thread to report when it stops making progress.
pub static WHERE: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
pub fn mark(what: &str) { if let Ok(mut w) = WHERE.lock() { w.clear(); w.push_str(what); } }
