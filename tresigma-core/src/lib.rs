//! Pure-logic core for tresigma: provisioning crypto, device-name crypto, link request body.
//! Formats follow libsignal-service-rs e4b545d and libsignal v0.109.3 (see docs/linking-protocol.md).
//! No I/O, no network.

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/signalservice.rs"));
}
pub mod device_name;
pub mod link;
pub mod provisioning;

#[derive(Debug)]
pub enum Error {
    Protobuf,
    BadKey,
    BadVersion(u8),
    BadBody,
    BadMac,
    BadPadding,
    Protocol(libsignal_protocol::SignalProtocolError),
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
