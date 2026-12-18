//! Signal profiles: key version, name/avatar cipher and the per-contact cache. No I/O besides `Storage`.
//! Formats from libsignal (`zkgroup::ProfileKey::get_profile_key_version`, `signal_crypto::Aes256Gcm*`) and Signal-Android's
//! `ProfileCipher` (blob = 12-byte nonce || AES-256-GCM ciphertext || 16-byte tag, key = the 32-byte profile key;
//! name = given \0 family, zero-padded to 53 or 257 bytes). Unverified against the real server.
use crate::{send::B64, store::{get, put, Shared, Storage}, Error};
use base64::Engine as _;
use poksho::{ShoApi, ShoHmacSha256};
use signal_crypto::{Aes256GcmDecryption, Aes256GcmEncryption};
use std::{cell::RefCell, collections::HashMap, rc::Rc};

pub const KEY_LEN: usize = 32;
/// Cached avatar thumbnails are at most this many pixels per side.
pub const THUMB: u16 = 24;
const MAX_STR: usize = 96;

pub fn uuid_bytes(aci: &str) -> Option<[u8; 16]> {
    let h: Vec<u8> = aci.bytes().filter(|b| *b != b'-').collect();
    if h.len() != 32 || aci.len() != 36 { return None; }
    let mut o = [0u8; 16];
    for (i, b) in o.iter_mut().enumerate() { *b = u8::from_str_radix(std::str::from_utf8(&h[i * 2..i * 2 + 2]).ok()?, 16).ok()?; }
    Some(o)
}

/// The `{version}` of `GET /v1/profile/{aci}/{version}`: hex of Sho("...GetProfileKeyVersion", key || aci uuid bytes).squeeze(32).
pub fn key_version(key: &[u8; KEY_LEN], aci: &str) -> Option<String> {
    let mut c = [0u8; KEY_LEN + 16];
    c[..KEY_LEN].copy_from_slice(key);
    c[KEY_LEN..].copy_from_slice(&uuid_bytes(aci)?);
    let mut sho = ShoHmacSha256::new(b"Signal_ZKGroup_20200424_ProfileKeyAndUid_ProfileKey_GetProfileKeyVersion");
    sho.absorb_and_ratchet(&c);
    let mut out = [0u8; 32];
    sho.squeeze_and_ratchet_into(&mut out);
    Some(out.iter().map(|b| format!("{b:02x}")).collect())
}

/// nonce || ciphertext || tag -> plaintext (None on a bad tag or short input).
pub fn gcm_open(key: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    if key.len() != KEY_LEN || blob.len() < 12 + 16 { return None; }
    let (nonce, rest) = blob.split_at(12);
    let (ct, tag) = rest.split_at(rest.len() - 16);
    let mut d = Aes256GcmDecryption::new(key, nonce, &[]).ok()?;
    let mut buf = ct.to_vec();
    d.decrypt(&mut buf);
    d.verify_tag(tag).ok()?;
    Some(buf)
}

/// Counterpart used by the simulator and the tests.
pub fn gcm_seal(key: &[u8], nonce: [u8; 12], plain: &[u8]) -> Vec<u8> {
    let mut e = Aes256GcmEncryption::new(key, &nonce, &[]).expect("32-byte key");
    let mut buf = plain.to_vec();
    e.encrypt(&mut buf);
    [&nonce[..], &buf, &e.compute_tag()].concat()
}

/// "Given Family" from the profile's base64 `name` field.
pub fn open_name(key: &[u8], b64: &str) -> Option<String> {
    let mut p = gcm_open(key, &B64.decode(b64).ok()?)?;
    while p.last() == Some(&0) { p.pop(); }
    let s = String::from_utf8(p).ok()?;
    let mut it = s.splitn(2, '\0');
    let (g, f) = (it.next()?.trim(), it.next().unwrap_or("").trim());
    let n = if f.is_empty() { g.to_string() } else { format!("{g} {f}") };
    (!n.is_empty()).then_some(n)
}

pub fn seal_name(key: &[u8], nonce: [u8; 12], given: &str, family: &str) -> String {
    let mut p = format!("{given}\0{family}").into_bytes();
    let to = if p.len() <= 53 { 53 } else { 257 };
    p.resize(to, 0);
    B64.encode(gcm_seal(key, nonce, &p))
}

/// `profiles/<random>` style avatar path from the profile JSON; it goes into a request line, so it is charset-checked.
pub fn valid_avatar_path(p: &str) -> bool {
    !p.is_empty() && p.len() <= 128 && !p.starts_with('/') && !p.contains("..") && p.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_./=".contains(&c))
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Thumb { pub w: u8, pub h: u8, pub rgb: Vec<u8> }

/// Everything we know about one account. `phone` = the name the primary device has for the contact (contacts sync).
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Contact {
    pub key: Option<[u8; KEY_LEN]>,
    pub name: String,
    pub phone: String,
    /// E.164 number from a sealed-sender certificate: last-resort display name. Personal data: never logged.
    pub number: String,
    pub path: String,
    pub fetched: bool,
    pub tries: u8,
    pub av_failed: bool,
    pub thumb: Option<Thumb>,
}

fn clip(s: &str) -> &str {
    let mut n = s.len().min(MAX_STR);
    while !s.is_char_boundary(n) { n -= 1; }
    &s[..n]
}

impl Contact {
    /// Phone's name first (what Signal itself shows), then the profile name, then the phone number; `None` = fall back to the short ACI.
    pub fn display(&self) -> Option<&str> {
        [self.phone.as_str(), self.name.as_str(), self.number.as_str()].into_iter().find(|s| !s.is_empty())
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut o = vec![1u8, self.key.is_some() as u8 | (self.fetched as u8) << 1 | (self.av_failed as u8) << 2 | (self.thumb.is_some() as u8) << 3 | (!self.number.is_empty() as u8) << 4, self.tries];
        o.extend_from_slice(&self.key.unwrap_or([0; KEY_LEN]));
        for s in [&self.name, &self.phone, &self.path] { let s = clip(s); o.push(s.len() as u8); o.extend_from_slice(s.as_bytes()); }
        if !self.number.is_empty() { let s = clip(&self.number); o.push(s.len() as u8); o.extend_from_slice(s.as_bytes()); } // flag bit 4; records without it are the old layout
        if let Some(t) = &self.thumb { o.extend_from_slice(&[t.w, t.h]); o.extend_from_slice(&t.rgb); }
        o
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 3 + KEY_LEN || b[0] != 1 { return None; }
        let f = b[1];
        let mut r = &b[3 + KEY_LEN..];
        let mut s = || -> Option<String> { let n = *r.first()? as usize; let v = r.get(1..1 + n)?; let out = String::from_utf8(v.to_vec()).ok()?; r = &r[1 + n..]; Some(out) };
        let (name, phone, path) = (s()?, s()?, s()?);
        let number = if f & 16 != 0 { s()? } else { String::new() };
        let thumb = if f & 8 != 0 {
            let (w, h) = (*r.first()?, *r.get(1)?);
            let rgb = r.get(2..2 + w as usize * h as usize * 3)?.to_vec();
            Some(Thumb { w, h, rgb })
        } else { None };
        Some(Contact { key: (f & 1 != 0).then(|| b[3..3 + KEY_LEN].try_into().unwrap()), name, phone, number, path, fetched: f & 2 != 0, tries: b[2], av_failed: f & 4 != 0, thumb })
    }
}

/// One small file per account (`pc/<aci>`) through the (encrypted) `Storage`; recently used records are kept in RAM.
pub struct ProfileDb<S> { st: Shared<S>, cache: RefCell<HashMap<String, Option<Rc<Contact>>>> }

impl<S: Storage> ProfileDb<S> {
    pub fn new(st: Shared<S>) -> Self { Self { st, cache: RefCell::new(HashMap::new()) } }
    fn path(aci: &str) -> Result<String, Error> {
        if aci.is_empty() || aci.len() > 64 || !aci.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') { return Err(Error::BadMessage("contact id")); }
        Ok(format!("pc/{aci}"))
    }
    pub fn get(&self, aci: &str) -> Option<Rc<Contact>> {
        if let Some(c) = self.cache.borrow().get(aci) { return c.clone(); }
        let c = Self::path(aci).ok().and_then(|p| get(&self.st, &p).ok().flatten()).and_then(|b| Contact::decode(&b)).map(Rc::new);
        let mut m = self.cache.borrow_mut();
        if m.len() >= 64 { m.clear(); }
        m.insert(aci.into(), c.clone());
        c
    }
    /// Apply `f` to the record (a default one if missing); saved only if it changed. Returns whether it did.
    pub fn update(&self, aci: &str, f: impl FnOnce(&mut Contact)) -> Result<bool, Error> {
        let old = self.get(aci).map(|c| (*c).clone());
        let mut c = old.clone().unwrap_or_default();
        f(&mut c);
        if old.as_ref() == Some(&c) || (old.is_none() && c == Contact::default()) { return Ok(false); }
        put(&self.st, &Self::path(aci)?, &c.encode()).map_err(|e| Error::Io(e.to_string()))?;
        self.cache.borrow_mut().insert(aci.into(), Some(Rc::new(c)));
        Ok(true)
    }
    /// Accounts with a record, for the one-off scan of fetches still to do.
    pub fn all(&self) -> Vec<String> { self.st.borrow().list("pc").unwrap_or_default() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn key_version_matches_libsignal_vectors() {
        // zkgroup profile_key_version.rs test_vectors: Aci::from_uuid_bytes([0xa;16]) / [1;32], [0xb;16] / [2;32]
        assert_eq!(key_version(&[1; 32], "0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a").unwrap(), "540169ba2813a4d92326faec4a07de372db4319ab3bb812827019fc8a771a38f");
        assert_eq!(key_version(&[2; 32], "0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b").unwrap(), "4a471108a53e1b278f43be5a8d18c6b5f26cd038ebec80c2cf3058059f3e8950");
        assert!(key_version(&[1; 32], "not-an-aci").is_none());
    }
    #[test]
    fn name_round_trip_and_tamper() {
        let k = [7u8; 32];
        for (g, f, len) in [("Ana", "", 53 + 28), ("Álvaro", "Núñez", 53 + 28), (&"x".repeat(60)[..], "y", 257 + 28)] {
            let b = seal_name(&k, [3; 12], g, f);
            assert_eq!(B64.decode(&b).unwrap().len(), len);
            assert_eq!(open_name(&k, &b).unwrap(), if f.is_empty() { g.to_string() } else { format!("{g} {f}") });
        }
        let mut raw = B64.decode(seal_name(&k, [3; 12], "Ana", "")).unwrap();
        raw[20] ^= 1;
        assert!(open_name(&k, &B64.encode(&raw)).is_none());
        assert!(open_name(&[8u8; 32], &seal_name(&k, [3; 12], "Ana", "")).is_none());
    }
    #[test]
    fn contact_record_round_trip() {
        let c = Contact { key: Some([9; 32]), name: "Ana".into(), phone: "Ana (móvil)".into(), path: "profiles/abc".into(), fetched: true, tries: 2, av_failed: false, thumb: Some(Thumb { w: 2, h: 1, rgb: vec![1, 2, 3, 4, 5, 6] }), number: String::new() };
        assert_eq!(Contact::decode(&c.encode()).unwrap(), c);
        // new optional number: round trip with and without a thumbnail, and a record written before the field existed still loads
        let old = c.encode();
        for t in [c.thumb.clone(), None] { let n = Contact { number: "+34600111222".into(), thumb: t, ..c.clone() }; assert_eq!(Contact::decode(&n.encode()).unwrap(), n); }
        assert_eq!(Contact::decode(&old).unwrap().number, "");
        assert_eq!(old[1] & 16, 0);
        // display priority: phone name > profile name > number > nothing (the caller then shows the short ACI)
        let mut p = Contact { number: "+34600111222".into(), ..Default::default() };
        assert_eq!(p.display(), Some("+34600111222"));
        p.name = "Ana".into(); assert_eq!(p.display(), Some("Ana"));
        p.phone = "Ana (móvil)".into(); assert_eq!(p.display(), Some("Ana (móvil)"));
        assert_eq!(Contact::default().display(), None);
        let d = Contact::default();
        assert_eq!(Contact::decode(&d.encode()).unwrap(), d);
        assert!(Contact::decode(&c.encode()[..40]).is_none());
        assert_eq!(c.display(), Some("Ana (móvil)"));
    }
    #[test]
    fn avatar_paths_are_checked() {
        assert!(valid_avatar_path("profiles/AbC-_1"));
        assert!(valid_avatar_path("profiles/AbC-_1=="), "base64url padding must be accepted");
        for bad in ["", "/profiles/x", "profiles/../x", "a b", "a\r\nHost: evil"] { assert!(!valid_avatar_path(bad), "{bad:?}"); }
    }
}
