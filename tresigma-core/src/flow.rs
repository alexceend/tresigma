//! Phase 1c: ProvisionMessage -> PUT /v1/devices/link (HTTP/1.1 bytes) -> persisted `Account`.
//! No I/O here: the caller supplies `send` (raw HTTP request bytes in, raw HTTP response bytes out).
//! Wire format per LSR e4b545d provisioning/mod.rs:176-400 + push_service/linking.rs; see docs/linking-protocol.md §1.9.
use crate::{link, proto::ProvisionMessage, provisioning::ProvisioningCipher, Error};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use libsignal_protocol::{GenericSignedPreKey, IdentityKey, IdentityKeyPair, PrivateKey};
use serde::{Deserialize, Serialize};

pub const HOST: &str = "chat.signal.org";
pub const DEVICE_NAME: &str = "tresigma 3DS";
pub const USER_AGENT: &str = "tresigma/0.1";

/// Everything needed after linking. Serialized as JSON with base64 blobs. Deliberately NOT `Debug`:
/// it holds private keys and the account password.
#[derive(Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Account {
    pub number: Option<String>,
    pub aci: String,
    pub pni: String,
    pub device_id: u32,
    pub password: String,
    pub registration_id: u32,
    pub aci_identity: String,
    pub aci_signed_pre_key: String,
    pub aci_kyber_last_resort: String,
    /// Our own 32-byte profile key (base64), from the ProvisionMessage at link time: needed to show our own name/photo.
    /// Absent for devices linked before this field existed (a re-link restores it; the phone's sent transcripts also carry it).
    #[serde(default)]
    pub profile_key: Option<String>,
    /// The phone's read-receipts setting at link time (`ProvisionMessage.readReceipts`); default of `receipts.read` until the phone says otherwise.
    #[serde(default)]
    pub read_receipts: Option<bool>,
    /// Account entropy pool (64 chars [0-9a-z]) from the ProvisionMessage: only used to derive the READ-ONLY storage-service key (storage_svc.rs).
    /// Lives only in the encrypted account file and is zeroized on drop. Absent on older links: `SyncMessage.Keys` then fills the store record `aep`.
    #[serde(default)]
    pub aep: Option<String>,
    // Not persisted on purpose: all PNI private material (identity, signed pre-key,
    // Kyber last-resort) are never read by the app. Older account.json files that still carry those fields load
    // fine (serde ignores unknown fields), but nothing rewrites an existing file (save_account refuses to overwrite),
    // so only newly linked devices stop storing them. Receiving PNI-addressed messages would need a relink: only the ACI store exists today.
}

impl Account {
    /// Plain JSON of the secrets: the caller wipes it (`Zeroizing`) and only hands it to an `EncStorage`.
    pub fn to_json(&self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(serde_json::to_vec(self).expect("plain struct"))
    }
    pub fn from_json(b: &[u8]) -> Result<Self, Error> {
        serde_json::from_slice(b).map_err(|_| Error::BadMessage("account file"))
    }
}

#[derive(Deserialize)]
struct LinkResponse {
    uuid: String,
    pni: String,
    #[serde(rename = "deviceId")]
    device_id: u32,
}

fn identity(public: Option<&Vec<u8>>, private: Option<&Vec<u8>>, what: &'static str) -> Result<IdentityKeyPair, Error> {
    let public = IdentityKey::decode(public.ok_or(Error::BadMessage(what))?).map_err(|_| Error::BadKey)?;
    let private = PrivateKey::deserialize(private.ok_or(Error::BadMessage(what))?).map_err(|_| Error::BadKey)?;
    // reject a mismatched pair: everything we sign would be unverifiable
    if private.public_key().map_err(|_| Error::BadKey)? != *public.public_key() {
        return Err(Error::BadMessage(what));
    }
    Ok(IdentityKeyPair::new(public, private))
}

fn alnum<R: rand::Rng>(rng: &mut R, n: usize) -> String {
    const A: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    (0..n).map(|_| A[rng.random_range(0..A.len())] as char).collect()
}

/// The server-side username for Basic auth. LSR (numbered accounts only) uses the E.164 number;
/// signal-cli (also numberless accounts) passes the ACI. We follow both: number if present, else ACI.
pub fn auth_username(number: Option<&str>, aci: &str) -> String {
    number.filter(|n| !n.is_empty()).unwrap_or(aci).to_string()
}

/// Build the complete HTTP/1.1 request (`Connection: close`, Content-Length, Basic auth).
pub fn http_request(username: &str, password: &str, body: &[u8]) -> Vec<u8> {
    let auth = B64.encode(format!("{username}:{password}"));
    let head = format!(
        "PUT /v1/devices/link HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Basic {auth}\r\nContent-Type: application/json\r\n\
         Accept: application/json\r\nUser-Agent: {USER_AGENT}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

/// Parse an HTTP/1.1 response. `Ok(None)` = need more bytes (unless `eof`, then the body runs to EOF).
pub fn parse_response(raw: &[u8], eof: bool) -> Result<Option<(u16, Vec<u8>)>, Error> {
    let bad = || Error::Transport("malformed HTTP response".into());
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if eof { Err(bad()) } else { Ok(None) };
    };
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| bad())?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|s| s.parse().ok()).ok_or_else(bad)?;
    let hdr = |name: &str| lines.clone().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()));
    let body = &raw[end + 4..];
    if hdr("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        let (mut out, mut rest) = (vec![], body);
        loop {
            let Some(p) = rest.windows(2).position(|w| w == b"\r\n") else { return if eof { Err(bad()) } else { Ok(None) } };
            let sz = std::str::from_utf8(&rest[..p]).map_err(|_| bad())?.split(';').next().unwrap().trim();
            if sz.is_empty() || sz.len() > 6 || !sz.bytes().all(|c| c.is_ascii_hexdigit()) { return Err(bad()); } // no "+", no 32-bit wrap
            let n = usize::from_str_radix(sz, 16).map_err(|_| bad())?;
            if n > 1 << 20 || out.len() + n > 1 << 20 { return Err(bad()); }
            if rest.len() < p + 2 + n + 2 { return if eof { Err(bad()) } else { Ok(None) }; }
            if n == 0 { return Ok(Some((status, out))); }
            out.extend_from_slice(&rest[p + 2..p + 2 + n]);
            rest = &rest[p + 2 + n + 2..];
        }
    }
    match hdr("content-length").map(|v| v.parse::<usize>()) {
        Some(Ok(n)) if n <= 1 << 20 => Ok((body.len() >= n).then(|| (status, body[..n].to_vec()))),
        Some(_) => Err(bad()),
        None => Ok(eof.then(|| (status, body.to_vec()))),
    }
}

fn map_status(status: u16) -> Error {
    Error::Link(status, match status {
        403 => "invalid provisioning code (expired?)",
        409 => "capability downgrade",
        411 => "device limit reached",
        422 => "invalid request",
        429 => "rate limited",
        _ => "unexpected status",
    })
}

/// Decrypt the envelope, build the link request, hand the raw HTTP bytes to `send`, and return the
/// finished account on a 200. Nothing is persisted here.
pub fn complete_link<R: rand::Rng + rand::CryptoRng>(
    rng: &mut R,
    cipher: &ProvisioningCipher,
    envelope: &[u8],
    send: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<Account, Error> {
    let m: ProvisionMessage = cipher.decrypt(envelope)?;
    let aci_id = identity(m.aci_identity_key_public.as_ref(), m.aci_identity_key_private.as_ref(), "aci identity")?;
    let pni_id = identity(m.pni_identity_key_public.as_ref(), m.pni_identity_key_private.as_ref(), "pni identity")?;
    let code = m.provisioning_code.clone().filter(|c| !c.is_empty()).ok_or(Error::BadMessage("provisioningCode"))?;
    let aci = m.aci.clone().filter(|s| !s.is_empty()).ok_or(Error::BadMessage("aci"))?.to_lowercase();
    let (password, reg, pni_reg) = (alnum(rng, 24), rng.random_range(1..16381u32), rng.random_range(1..16381u32));
    let (req, keys) = link::build(rng, &link::LinkInput {
        provisioning_code: &code, device_name: DEVICE_NAME, aci_identity: &aci_id, pni_identity: &pni_id,
        registration_id: reg, pni_registration_id: pni_reg,
    })?;
    let body = serde_json::to_vec(&req).expect("plain struct");
    let number = m.number.clone().filter(|n| !n.is_empty());
    let raw = send(&http_request(&auth_username(number.as_deref(), &aci), &password, &body)).map_err(Error::Transport)?;
    let (status, resp) = parse_response(&raw, true)?.ok_or_else(|| Error::Transport("no response".into()))?;
    if status != 200 {
        return Err(map_status(status));
    }
    let r: LinkResponse = serde_json::from_slice(&resp).map_err(|_| Error::Link(status, "unparseable response"))?;
    let b = |v: &[u8]| B64.encode(v);
    Ok(Account {
        number,
        aci: r.uuid,
        pni: r.pni,
        device_id: r.device_id,
        password,
        registration_id: reg,
        aci_identity: b(&aci_id.serialize()),
        aci_signed_pre_key: b(&keys.aci_signed.serialize()?),
        aci_kyber_last_resort: b(&keys.aci_kyber.serialize()?),
        profile_key: m.profile_key.as_ref().filter(|k| k.len() == 32).map(|k| b(k)),
        read_receipts: m.read_receipts,
        aep: m.account_entropy_pool.filter(|a| crate::storage_svc::valid_aep(a)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_account_file_still_loads_and_drops_unused_secrets() {
        let old = br#"{"number":null,"aci":"a","pni":"p","device_id":2,"password":"pw","registration_id":5,"pni_registration_id":6,
            "profile_key":"cGs=","account_entropy_pool":"aep","aci_identity":"i","pni_identity":"j","aci_signed_pre_key":"s",
            "pni_signed_pre_key":"t","aci_kyber_last_resort":"k","pni_kyber_last_resort":"l"}"#;
        let a = Account::from_json(old).unwrap();
        assert_eq!((a.aci.as_str(), a.device_id, a.registration_id), ("a", 2, 5));
        let out = String::from_utf8(a.to_json().to_vec()).unwrap(); // a re-serialised Account (a new link) has none of them
        assert_eq!(a.profile_key.as_deref(), Some("cGs=")); // the profile key is kept again (our own name/photo)
        { let a = Account::from_json(br#"{"number":null,"aci":"a","pni":"p","device_id":2,"password":"pw","registration_id":5,"aci_identity":"i","aci_signed_pre_key":"s","aci_kyber_last_resort":"k"}"#).unwrap(); assert!(a.profile_key.is_none() && a.read_receipts.is_none()); }
        assert!(a.aep.is_none()); // the legacy field name is not the new one: an old file's value is ignored
        for gone in ["account_entropy_pool", "pni_identity", "pni_signed_pre_key", "pni_kyber_last_resort"] {
            assert!(!out.contains(gone), "{gone} still persisted");
        }
    }

    #[test]
    fn chunked_limits() {
        let r = |b: &[u8]| parse_response(b, true);
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let with = |c: &[u8]| [&head[..], c].concat();
        assert!(matches!(r(&with(b"3\r\nabc\r\n0\r\n\r\n")), Ok(Some((200, b))) if b == b"abc"));
        assert!(r(&with(b"100001\r\n")).is_err()); // > 1 MiB
        assert!(r(&with(b"+3\r\nabc\r\n0\r\n\r\n")).is_err());
        assert!(r(&with(b"100000000A\r\n")).is_err()); // 1<<32 | 10 (rejected by the digit-count guard; from_str_radix itself errors on overflow)
        assert!(r(&with(b"\r\n")).is_err());
        let big = [vec![b'A'; 0], b"80000\r\n".to_vec(), vec![0; 0x80000], b"\r\n".to_vec(), b"80001\r\n".to_vec()].concat();
        assert!(r(&with(&big)).is_err()); // cumulative cap
    }
}
