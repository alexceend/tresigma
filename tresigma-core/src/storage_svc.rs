//! Storage service, READ ONLY (docs/storage-contacts.md): the phone's `ContactRecord`s carry every contact's profile key and names, which
//! the phone never sends us otherwise. Pure logic; the engine (`sc_step`) runs ONE bounded step per idle tick.
//! Keys: AEP -> HKDF("20240801_SIGNAL_SVR_MASTER_KEY") -> HMAC("Storage Service Encryption") = storage key (libsignal account-keys lib.rs);
//! manifest key = HMAC(storage key, "Manifest_<version>"); item key = HMAC(storage key, "Item_<b64 raw id>") or, when the manifest carries
//! `recordIkm`, HKDF(recordIkm, info "20240801_SIGNAL_STORAGE_SERVICE_ITEM_" || raw id) (mautrix-signal storageservice.go, public).
//! Blobs are `nonce(12) || AES-256-GCM ciphertext || tag(16)` like profiles. Unverified against the real server.
use crate::{profile, send::B64};
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use prost::Message;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const HOST: &str = "storage.signal.org";
pub const MAX_BODY: usize = 1 << 20;
/// Records per `read` request (response about 150 B each) and the most contact ids one manifest may queue.
pub const BATCH: usize = 40;
pub const MAX_IDS: usize = 4000;
const CONTACT: i32 = 1;

#[derive(Clone, PartialEq, Message)]
pub struct Manifest { #[prost(uint64, optional, tag = "1")] pub version: Option<u64>, #[prost(bytes = "vec", optional, tag = "2")] pub value: Option<Vec<u8>> }
#[derive(Clone, PartialEq, Message)]
pub struct Identifier { #[prost(bytes = "vec", optional, tag = "1")] pub raw: Option<Vec<u8>>, #[prost(int32, optional, tag = "2")] pub kind: Option<i32> }
#[derive(Clone, PartialEq, Message)]
pub struct ManifestRecord {
    #[prost(uint64, optional, tag = "1")] pub version: Option<u64>,
    #[prost(message, repeated, tag = "2")] pub identifiers: Vec<Identifier>,
    #[prost(bytes = "vec", optional, tag = "4")] pub record_ikm: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, Message)]
pub struct Item { #[prost(bytes = "vec", optional, tag = "1")] pub key: Option<Vec<u8>>, #[prost(bytes = "vec", optional, tag = "2")] pub value: Option<Vec<u8>> }
#[derive(Clone, PartialEq, Message)]
pub struct Items { #[prost(message, repeated, tag = "1")] pub items: Vec<Item> }
#[derive(Clone, PartialEq, Message)]
pub struct ReadOp { #[prost(bytes = "vec", repeated, tag = "1")] pub keys: Vec<Vec<u8>> }
#[derive(Clone, PartialEq, Message)]
pub struct Record { #[prost(message, optional, tag = "1")] pub contact: Option<ContactRecord> }
#[derive(Clone, PartialEq, Message)]
pub struct ContactRecord {
    #[prost(string, optional, tag = "1")] pub aci: Option<String>,
    #[prost(bytes = "vec", optional, tag = "3")] pub profile_key: Option<Vec<u8>>,
    #[prost(string, optional, tag = "6")] pub given_name: Option<String>,
    #[prost(string, optional, tag = "7")] pub family_name: Option<String>,
    #[prost(string, optional, tag = "17")] pub system_given_name: Option<String>,
    #[prost(string, optional, tag = "18")] pub system_family_name: Option<String>,
    #[prost(bytes = "vec", optional, tag = "25")] pub aci_binary: Option<Vec<u8>>,
}

pub fn valid_aep(s: &str) -> bool { s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || c.is_ascii_lowercase()) }

fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    m.update(msg);
    m.finalize().into_bytes().into()
}
fn hkdf(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut o = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, ikm).expand(info, &mut o).expect("32 bytes");
    o
}

pub fn storage_key(aep: &str) -> Option<Zeroizing<[u8; 32]>> {
    if !valid_aep(aep) { return None; }
    let master = Zeroizing::new(hkdf(aep.as_bytes(), b"20240801_SIGNAL_SVR_MASTER_KEY"));
    Some(Zeroizing::new(hmac(&*master, b"Storage Service Encryption")))
}
pub fn manifest_key(sk: &[u8; 32], version: u64) -> [u8; 32] { hmac(sk, format!("Manifest_{version}").as_bytes()) }
pub fn item_key(sk: &[u8; 32], ikm: Option<&[u8]>, raw: &[u8]) -> [u8; 32] {
    match ikm {
        None => hmac(sk, format!("Item_{}", B64.encode(raw)).as_bytes()),
        Some(i) => hkdf(i, &[&b"20240801_SIGNAL_STORAGE_SERVICE_ITEM_"[..], raw].concat()),
    }
}

/// `{"username":..,"password":..}` of `GET /v1/storage/auth` -> the Authorization header value (a secret: never logged).
pub fn auth_header(json: &[u8]) -> Result<Zeroizing<String>, String> {
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|_| "storage auth: JSON")?;
    let (u, p) = (v["username"].as_str().ok_or("storage auth: no username")?, v["password"].as_str().ok_or("storage auth: no password")?);
    Ok(Zeroizing::new(format!("Basic {}", B64.encode(format!("{u}:{p}")))))
}
/// HTTP/1.0 so the response is never chunked (what attach.rs's reader supports).
pub fn manifest_request(auth: &str, have: u64) -> Vec<u8> {
    let v = if have > 0 { format!("/version/{have}") } else { String::new() };
    format!("GET /v1/storage/manifest{v} HTTP/1.0\r\nHost: {HOST}\r\nAuthorization: {auth}\r\nUser-Agent: tresigma/0.1\r\nAccept: application/x-protobuf\r\n\r\n").into_bytes()
}
pub fn read_request(auth: &str, keys: &[Vec<u8>]) -> Vec<u8> {
    let body = ReadOp { keys: keys.to_vec() }.encode_to_vec();
    let head = format!("PUT /v1/storage/read HTTP/1.0\r\nHost: {HOST}\r\nAuthorization: {auth}\r\nUser-Agent: tresigma/0.1\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\n\r\n", body.len());
    [head.into_bytes(), body].concat()
}

/// Manifest response -> (version, contact ids, recordIkm).
pub fn parse_manifest(sk: &[u8; 32], body: &[u8]) -> Result<(u64, Vec<Vec<u8>>, Option<Vec<u8>>), String> {
    let m = Manifest::decode(body).map_err(|_| "manifest: protobuf")?;
    let v = m.version.ok_or("manifest: no version")?;
    let pt = profile::gcm_open(&manifest_key(sk, v), m.value.as_deref().unwrap_or_default()).ok_or("manifest: does not decrypt (stale key?)")?;
    let r = ManifestRecord::decode(&*pt).map_err(|_| "manifest: record protobuf")?;
    let ids = r.identifiers.into_iter().filter(|i| i.kind == Some(CONTACT)).filter_map(|i| i.raw).filter(|r| !r.is_empty() && r.len() <= 32).collect();
    Ok((v, ids, r.record_ikm.filter(|k| !k.is_empty())))
}

/// What a contact record gives us: account, profile key, profile-name fallback and the phone's address-book name.
#[derive(Debug, PartialEq)]
pub struct Info { pub aci: String, pub key: Option<[u8; 32]>, pub name: String, pub phone: String }

fn uuid_str(b: &[u8]) -> Option<String> { uuid::Uuid::from_slice(b).ok().map(|u| u.hyphenated().to_string()) }
fn join(g: &Option<String>, f: &Option<String>) -> String {
    crate::gtitle::clean_title(&format!("{} {}", g.as_deref().unwrap_or(""), f.as_deref().unwrap_or("")))
}
/// Decrypt one item; `None` for anything that is not a usable contact (other record types, bad tag, no ACI).
pub fn open_contact(sk: &[u8; 32], ikm: Option<&[u8]>, it: &Item) -> Option<Info> {
    let pt = profile::gcm_open(&item_key(sk, ikm, it.key.as_deref()?), it.value.as_deref()?)?;
    let c = Record::decode(&*pt).ok()?.contact?;
    let aci = c.aci.as_deref().map(str::to_lowercase).filter(|a| profile::uuid_bytes(a).is_some()).or_else(|| uuid_str(c.aci_binary.as_deref()?))?;
    Some(Info { aci, key: c.profile_key.as_deref().and_then(|k| <[u8; 32]>::try_from(k).ok()), name: join(&c.given_name, &c.family_name), phone: join(&c.system_given_name, &c.system_family_name) })
}
pub fn parse_items(body: &[u8]) -> Result<Vec<Item>, String> { Items::decode(body).map(|i| i.items).map_err(|_| "read: protobuf".into()) }

/// Per-session state of the engine's storage sync (`phase`: 0 credentials, 1 manifest, 2 reading records, 3 done). `ver` and `known` are
/// persisted in the encrypted store (`scs`): the manifest version fully read, and every contact id already read (a changed record gets a new id).
#[derive(Default)]
pub struct Sc {
    pub phase: u8, pub loaded: bool, pub dead: bool, pub fails: u8, pub auth: Option<Zeroizing<String>>, pub key: Option<Zeroizing<[u8; 32]>>,
    pub ikm: Option<Vec<u8>>, pub ver: u64, pub new_ver: u64, pub todo: std::collections::VecDeque<Vec<u8>>, pub known: std::collections::HashSet<Vec<u8>>,
    pub next: Option<std::time::Instant>, pub batches: u32, pub applied: u32, pub ev: String,
}
pub const STATE: &str = "scs2"; // v1 ("scs") skipped every contact without a chat: those records must be read again
impl Sc {
    pub fn encode(&self, ver: u64) -> Vec<u8> {
        let mut v = ver.to_be_bytes().to_vec();
        for k in &self.known { v.push(k.len() as u8); v.extend(k); }
        v
    }
    pub fn load(&mut self, b: &[u8]) {
        self.loaded = true;
        let Some(h) = b.get(..8) else { return };
        self.ver = u64::from_be_bytes(h.try_into().unwrap());
        let mut r = &b[8..];
        while let Some((&n, rest)) = r.split_first() {
            let Some(k) = rest.get(..n as usize) else { break };
            self.known.insert(k.to_vec());
            r = &rest[n as usize..];
        }
    }
}

/// Primary-device side for the simulated server and the tests.
#[cfg(any(test, feature = "sim-primary"))]
pub mod fake {
    use super::*;
    pub fn seal_item(sk: &[u8; 32], ikm: Option<&[u8]>, raw: &[u8], c: ContactRecord, nonce: [u8; 12]) -> Item {
        let v = profile::gcm_seal(&item_key(sk, ikm, raw), nonce, &Record { contact: Some(c) }.encode_to_vec());
        Item { key: Some(raw.to_vec()), value: Some(v) }
    }
    pub fn seal_manifest(sk: &[u8; 32], version: u64, ids: &[Vec<u8>], ikm: Option<&[u8]>) -> Vec<u8> {
        let r = ManifestRecord { version: Some(version), identifiers: ids.iter().map(|r| Identifier { raw: Some(r.clone()), kind: Some(CONTACT) }).collect(), record_ikm: ikm.map(<[u8]>::to_vec) };
        Manifest { version: Some(version), value: Some(profile::gcm_seal(&manifest_key(sk, version), [5; 12], &r.encode_to_vec())) }.encode_to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ACI: &str = "aaaaaaaa-1111-4222-8333-444444444444";
    fn rec(aci: &str) -> ContactRecord { ContactRecord { aci: Some(aci.into()), profile_key: Some(vec![7; 32]), given_name: Some("Ana".into()), family_name: Some("\u{202E}Gil".into()), system_given_name: Some("Anita".into()), ..Default::default() } }

    #[test]
    fn derivation_is_stable_and_validated() {
        let aep = "a".repeat(64);
        let k = storage_key(&aep).unwrap();
        assert_eq!(*k, *storage_key(&aep).unwrap());
        assert_ne!(*k, *storage_key(&"b".repeat(64)).unwrap());
        for bad in ["", "A".repeat(64).as_str(), "a".repeat(63).as_str(), "aep"] { assert!(storage_key(bad).is_none()); }
        assert_ne!(manifest_key(&k, 1), manifest_key(&k, 2));
        assert_ne!(item_key(&k, None, b"x"), item_key(&k, Some(&[1; 32]), b"x"));
    }

    #[test]
    fn manifest_and_contact_round_trip_with_and_without_ikm() {
        let sk = *storage_key(&"c".repeat(64)).unwrap();
        for ikm in [None, Some(vec![9u8; 32])] {
            let ids = vec![vec![1u8; 16], vec![2u8; 16]];
            let (v, got, i) = parse_manifest(&sk, &fake::seal_manifest(&sk, 7, &ids, ikm.as_deref())).unwrap();
            assert_eq!((v, got, &i), (7, ids, &ikm));
            let it = fake::seal_item(&sk, ikm.as_deref(), &[1; 16], rec(ACI), [3; 12]);
            let info = open_contact(&sk, ikm.as_deref(), &it).unwrap();
            assert_eq!((info.aci.as_str(), info.key, info.name.as_str(), info.phone.as_str()), (ACI, Some([7; 32]), "Ana Gil", "Anita"));
            assert!(open_contact(&[0; 32], ikm.as_deref().map(|_| &[1u8; 32][..]), &it).is_none(), "another key must not open it");
        }
        assert!(parse_manifest(&[0; 32], &fake::seal_manifest(&sk, 7, &[], None)).is_err());
        let it = fake::seal_item(&sk, None, &[1; 16], ContactRecord { aci: Some("not-an-aci".into()), ..Default::default() }, [3; 12]);
        assert!(open_contact(&sk, None, &it).is_none());
    }

    #[test]
    fn state_round_trip_and_requests() {
        let mut s = Sc::default();
        s.known.insert(vec![1; 16]); s.known.insert(vec![2; 5]);
        let mut t = Sc::default();
        t.load(&s.encode(42));
        assert_eq!((t.ver, t.known), (42, s.known));
        let a = auth_header(br#"{"username":"u","password":"p"}"#).unwrap();
        assert_eq!(*a, "Basic dTpw");
        assert!(String::from_utf8_lossy(&manifest_request(&a, 5)).starts_with("GET /v1/storage/manifest/version/5 HTTP/1.0\r\n"));
        let r = read_request(&a, &[vec![1; 16]]);
        assert!(r.starts_with(b"PUT /v1/storage/read HTTP/1.0\r\n") && ReadOp::decode(&r[r.len() - 18..]).unwrap().keys == vec![vec![1u8; 16]]);
    }
}
