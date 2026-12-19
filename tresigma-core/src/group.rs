//! Groups V2, receive side: group identity from the master key, the persisted Sender Key store, and the "no key yet" deferral policy.
//!
//! Identity: `GroupSecretParams::derive_from_master_key` (libsignal rust/zkgroup/src/api/groups/group_params.rs) is
//! `Sho("Signal_ZKGroup_20200424_GroupMasterKey_GroupSecretParams_DeriveFromMasterKey", master_key)` and the FIRST 32 squeezed
//! bytes are the group identifier (`GroupIdentifierBytes`). We reproduce exactly that with `poksho` (already a dependency) instead of pulling zkgroup in.
//!
//! Sender keys: records live in `sk/<aci>.<device>.<distribution id, 32 hex>` through the same `put`/`get` as everything else
//! (so they are encrypted by `EncStorage` on the console). Bounded: a record above `MAX_RECORD` is refused, at most `MAX_PER_SENDER`
//! keys per sender and `MAX_KEYS` overall. Eviction is deterministic LRU: `skuse` records when each key was last used (coarse, rewritten at
//! most every `TOUCH_EVERY_S`); a sender over its quota loses its own least recently used key, and when the store is full the globally least
//! recently used goes, unless it was used in the last `PROTECT_S`: then the NEW key is refused, so a flood cannot flush live keys.
use crate::store::{get, ioe, put, Shared, Storage};
use async_trait::async_trait;
use libsignal_protocol::{error::Result as SResult, ProtocolAddress, SenderKeyRecord, SenderKeyStore, SignalProtocolError};
use poksho::{ShoApi, ShoHmacSha256};
use uuid::Uuid;

pub const MASTER_KEY_LEN: usize = 32;
const MAX_RECORD: usize = 192 * 1024;
const MAX_KEYS: usize = 256;
const MAX_PER_SENDER: usize = 8;
const PROTECT_S: u64 = 30 * 60;
const TOUCH_EVERY_S: u64 = 10 * 60;
/// A group message we cannot open yet (no sender key) is acked and dropped only after BOTH: this many deliveries (one per websocket
/// connection, so reconnect flaps count) AND `MAX_DEFER_AGE_S` since the first one. Flaps within hours therefore never lose a message,
/// and it cannot be redelivered forever (the first delivery after the age bound ends it).
pub const MAX_DEFERRALS: u32 = 3;
pub const MAX_DEFER_AGE_S: u64 = 6 * 3600;
const MAX_DEFER_ENTRIES: usize = 48;
const MAX_RETRY_ENTRIES: usize = 64;

/// 32-byte group identifier of a master key (None if the key is not 32 bytes).
pub fn group_id(master_key: &[u8]) -> Option<[u8; 32]> {
    if master_key.len() != MASTER_KEY_LEN { return None; }
    let mut sho = ShoHmacSha256::new(b"Signal_ZKGroup_20200424_GroupMasterKey_GroupSecretParams_DeriveFromMasterKey");
    sho.absorb_and_ratchet(master_key);
    let mut id = [0u8; 32];
    sho.squeeze_and_ratchet_into(&mut id);
    Some(id)
}

/// Thread key of a group: `g-<64 hex>` (66 chars, so `MessageDb::path` allows 72).
pub fn thread_key(id: &[u8; 32]) -> String {
    format!("g-{}", id.iter().map(|b| format!("{b:02x}")).collect::<String>())
}
pub fn is_group(thread: &str) -> bool { thread.starts_with("g-") }
/// "Grupo 84e2" while the title is unknown.
pub fn short_label(thread: &str) -> String { format!("Grupo {}", thread.strip_prefix("g-").unwrap_or(thread).chars().take(4).collect::<String>()) }

pub struct SenderKeyFiles<S>(pub(crate) Shared<S>);

fn path(a: &ProtocolAddress, id: Uuid) -> SResult<String> {
    let n = a.name();
    if n.is_empty() || n.len() > 64 || !n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') { return Err(SignalProtocolError::InvalidArgument("address name".into())); }
    Ok(format!("sk/{n}.{}.{}", u32::from(a.device_id()), id.simple()))
}

#[async_trait(?Send)]
impl<S: Storage> SenderKeyStore for SenderKeyFiles<S> {
    async fn store_sender_key(&mut self, sender: &ProtocolAddress, id: Uuid, r: &SenderKeyRecord) -> SResult<()> {
        let (p, b) = (path(sender, id)?, r.serialize()?);
        if b.len() > MAX_RECORD { return Err(SignalProtocolError::InvalidState("store_sender_key", "record too large".into())); }
        let name = p.strip_prefix("sk/").unwrap_or(&p).to_string();
        let have: Vec<String> = self.0.borrow().list("sk").map_err(ioe)?.into_iter().filter(|f| !f.ends_with(".tmp")).collect();
        if !have.contains(&name) {
            let (now, used) = (now_s(), uses(&self.0).map_err(ioe)?);
            let stamp = |f: &String| used.get(f).copied().unwrap_or(0);
            let mine = format!("{}.", sender.name());
            let own: Vec<&String> = have.iter().filter(|f| f.starts_with(&mine)).collect();
            let victim = if own.len() >= MAX_PER_SENDER { own.into_iter().min_by_key(|f| (stamp(f), (*f).clone())) }
                else if have.len() >= MAX_KEYS { have.iter().min_by_key(|f| (stamp(f), (*f).clone())).filter(|f| now.saturating_sub(stamp(f)) >= PROTECT_S) }
                else { None };
            if victim.is_none() && have.len() >= MAX_KEYS { return Err(SignalProtocolError::InvalidState("store_sender_key", "sender key store full of recently used keys".into())); }
            if let Some(v) = victim { self.0.borrow_mut().remove(&format!("sk/{v}")).map_err(ioe)?; }
        }
        put(&self.0, &p, &b).map_err(ioe)?;
        touch(&self.0, &name, true).map_err(ioe)
    }
    async fn load_sender_key(&mut self, sender: &ProtocolAddress, id: Uuid) -> SResult<Option<SenderKeyRecord>> {
        let p = path(sender, id)?;
        let r = get(&self.0, &p).map_err(ioe)?.map(|b| SenderKeyRecord::deserialize(&b)).transpose()?;
        if r.is_some() { touch(&self.0, p.strip_prefix("sk/").unwrap_or(&p), false).map_err(ioe)?; }
        Ok(r)
    }
}

fn now_s() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) }
fn uses<S: Storage>(st: &Shared<S>) -> std::io::Result<std::collections::HashMap<String, u64>> {
    Ok(String::from_utf8_lossy(&get(st, "skuse")?.unwrap_or_default()).lines().filter_map(|l| { let (k, n) = l.split_once(' ')?; Some((k.to_string(), n.parse().ok()?)) }).collect())
}
/// Mark key file `name` as used now. A load only rewrites `skuse` when the stamp is older than `TOUCH_EVERY_S` (one SD write per 10 minutes at most).
fn touch<S: Storage>(st: &Shared<S>, name: &str, force: bool) -> std::io::Result<()> {
    let (now, mut u) = (now_s(), uses(st)?);
    if !force && u.get(name).is_some_and(|t| now.saturating_sub(*t) < TOUCH_EVERY_S) { return Ok(()); }
    u.insert(name.to_string(), now);
    let live: std::collections::HashSet<String> = st.borrow().list("sk")?.into_iter().collect();
    u.retain(|k, _| live.contains(k) || k == name);
    let mut v: Vec<_> = u.into_iter().collect();
    v.sort();
    put(st, "skuse", v.iter().map(|(k, n)| format!("{k} {n}\n")).collect::<String>().as_bytes())
}

/// Count one more delivery of the not-yet-decryptable message `key` (server guid) at `now_s` (unix seconds) and return
/// (deliveries so far, seconds since the first one). Persisted in `skdefer` (`<key> <count> <first seen>` lines, newest last, at most
/// `MAX_DEFER_ENTRIES`; the old two-field format reads as "first seen now").
pub fn defer_bump<S: Storage>(st: &Shared<S>, key: &str, now_s: u64) -> std::io::Result<(u32, u64)> {
    let key: String = key.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(64).collect();
    let raw = get(st, "skdefer")?.unwrap_or_default();
    let mut v: Vec<(String, u32, u64)> = String::from_utf8_lossy(&raw).lines().filter_map(|l| { let mut f = l.split(' '); Some((f.next()?.to_string(), f.next()?.parse().ok()?, f.next().and_then(|t| t.parse().ok()).unwrap_or(now_s))) }).collect();
    let (n, first) = match v.iter().position(|(k, ..)| *k == key) { Some(i) => { let mut e = v.remove(i); e.1 += 1; let r = (e.1, e.2); v.push(e); r } None => { v.push((key, 1, now_s)); (1, now_s) } };
    let skip = v.len().saturating_sub(MAX_DEFER_ENTRIES);
    put(st, "skdefer", v[skip..].iter().map(|(k, n, t)| format!("{k} {n} {t}\n")).collect::<String>().as_bytes())?;
    Ok((n, now_s.saturating_sub(first)))
}

/// True the first time `(sender, device, ts)` is asked for, and records it (persisted in `skretry`, newest last, at most
/// `MAX_RETRY_ENTRIES` lines): one retry request per original message, ever, so reconnects and restarts never repeat it.
pub fn retry_once<S: Storage>(st: &Shared<S>, sender: &str, dev: u32, ts: u64) -> std::io::Result<bool> {
    let key = format!("{} {dev} {ts}", sender.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(40).collect::<String>());
    let raw = get(st, "skretry")?.unwrap_or_default();
    let mut v: Vec<String> = String::from_utf8_lossy(&raw).lines().map(String::from).collect();
    if v.contains(&key) { return Ok(false); }
    v.push(key);
    let skip = v.len().saturating_sub(MAX_RETRY_ENTRIES);
    put(st, "skretry", v[skip..].iter().map(|l| format!("{l}\n")).collect::<String>().as_bytes())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{e2e::Tmp, store::{block_on, Store}};
    use libsignal_protocol::{create_sender_key_distribution_message, group_decrypt, group_encrypt, process_sender_key_distribution_message, DeviceId, IdentityKeyPair, SenderKeyDistributionMessage};

    #[test]
    fn group_id_matches_libsignal_zkgroup() {
        // GroupSecretParams::derive_from_master_key(GroupMasterKey::new(TEST_ARRAY_32_1)).get_group_identifier(), computed by running
        // vendor/libsignal's own zkgroup 0.9.0 (the vector is not hard-coded in libsignal's tests).
        let mk: Vec<u8> = (100u8..132).collect();
        let id = group_id(&mk).unwrap();
        assert_eq!(id.iter().map(|b| format!("{b:02x}")).collect::<String>(), "84e256730548f8ba09069b223eccc133f599f9827edc7084f8921e4a70cd9e4c");
        assert_eq!(thread_key(&id), "g-84e256730548f8ba09069b223eccc133f599f9827edc7084f8921e4a70cd9e4c");
        assert!(group_id(&mk[..31]).is_none());
    }

    #[test]
    fn sender_key_round_trip_through_two_stores_and_reload() {
        let mut rng = rand::rng();
        let (ta, tb) = (Tmp::new("ska"), Tmp::new("skb"));
        let mut a = Store::create(ta.fs(), IdentityKeyPair::generate(&mut rng), 1).unwrap();
        let mut b = Store::create(tb.fs(), IdentityKeyPair::generate(&mut rng), 2).unwrap();
        let addr = ProtocolAddress::new("aaaaaaaa-1111-4222-8333-444444444444".into(), DeviceId::new(1).unwrap());
        let dist = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
        let skdm = block_on(create_sender_key_distribution_message(&addr, dist, &mut a.sender, &mut rng)).unwrap();
        // before the distribution message the second store has no key
        let c1 = block_on(group_encrypt(&mut a.sender, &addr, dist, b"hola grupo", &mut rng)).unwrap();
        let c2 = block_on(group_encrypt(&mut a.sender, &addr, dist, b"segundo", &mut rng)).unwrap();
        let e = block_on(group_decrypt(c1.serialized(), &mut b.sender, &addr)).unwrap_err();
        assert!(matches!(e, SignalProtocolError::NoSenderKeyState { .. }));
        block_on(process_sender_key_distribution_message(&addr, &SenderKeyDistributionMessage::try_from(skdm.serialized()).unwrap(), &mut b.sender)).unwrap();
        // out of order is fine (skipped keys), and a restart in between loses nothing
        assert_eq!(block_on(group_decrypt(c2.serialized(), &mut b.sender, &addr)).unwrap(), b"segundo");
        let mut b = Store::open(tb.fs()).unwrap();
        assert_eq!(block_on(group_decrypt(c1.serialized(), &mut b.sender, &addr)).unwrap(), b"hola grupo");
        // replay of an already opened message is refused
        assert!(block_on(group_decrypt(c1.serialized(), &mut b.sender, &addr)).is_err());
        assert_eq!(b.count("sk"), 1);
    }

    fn skdm<S: Storage>(s: &mut Store<S>, name: &str, id: u128) -> SResult<SenderKeyDistributionMessage> {
        let addr = ProtocolAddress::new(name.into(), DeviceId::new(1).unwrap());
        block_on(create_sender_key_distribution_message(&addr, Uuid::from_u128(id), &mut s.sender, &mut rand::rng()))
    }
    fn who(i: usize) -> String { format!("aaaaaaaa-1111-4222-8333-{i:012}") }

    #[test]
    fn store_is_bounded_lru_protects_recent_keys_and_caps_per_sender() {
        let t = Tmp::new("skcap");
        let mut s = Store::create(t.fs(), IdentityKeyPair::generate(&mut rand::rng()), 1).unwrap();
        for i in 0..MAX_KEYS { skdm(&mut s, &who(i), i as u128).unwrap(); }
        assert_eq!(s.count("sk"), MAX_KEYS);
        // all of them were used just now: a flood of new keys cannot flush them, the newcomer is refused
        for i in 0..10 { assert!(skdm(&mut s, &who(1000 + i), 9).is_err()); }
        assert_eq!(s.count("sk"), MAX_KEYS);
        // age every stamp (key i used i seconds after epoch+1h): the least recently used (i = 0) goes, deterministically
        let st = s.shared();
        let old: String = (0..MAX_KEYS).map(|i| format!("{}.1.{} {}\n", who(i), Uuid::from_u128(i as u128).simple(), 3600 + i)).collect();
        put(&st, "skuse", old.as_bytes()).unwrap();
        skdm(&mut s, &who(2000), 1).unwrap();
        assert_eq!(s.count("sk"), MAX_KEYS);
        assert!(get(&st, &format!("sk/{}.1.{}", who(0), Uuid::from_u128(0).simple())).unwrap().is_none());
        assert!(get(&st, &format!("sk/{}.1.{}", who(1), Uuid::from_u128(1).simple())).unwrap().is_some());
        skdm(&mut s, &who(2001), 1).unwrap();
        assert!(get(&st, &format!("sk/{}.1.{}", who(1), Uuid::from_u128(1).simple())).unwrap().is_none());
        // one sender distributing many ids only churns its own slots
        let t2 = Tmp::new("skper");
        let mut s2 = Store::create(t2.fs(), IdentityKeyPair::generate(&mut rand::rng()), 1).unwrap();
        skdm(&mut s2, &who(1), 1).unwrap();
        for id in 0..40u128 { skdm(&mut s2, &who(7), 100 + id).unwrap(); }
        assert_eq!(s2.count("sk"), MAX_PER_SENDER + 1);
    }

    #[test]
    fn defer_counter_persists_and_has_an_age() {
        let t = Tmp::new("skdefer");
        let s = Store::create(t.fs(), IdentityKeyPair::generate(&mut rand::rng()), 1).unwrap();
        let st = s.shared();
        assert_eq!([defer_bump(&st, "guid-1", 100).unwrap(), defer_bump(&st, "guid-1", 160).unwrap(), defer_bump(&st, "guid-2", 160).unwrap()], [(1, 0), (2, 60), (1, 0)]);
        put(&st, "skdefer", b"old 2\n").unwrap(); // pre-age format
        assert_eq!(defer_bump(&st, "old", 500).unwrap(), (3, 0));
        for i in 0..100 { defer_bump(&st, &format!("g{i}"), 1).unwrap(); }
        assert!(String::from_utf8(get(&st, "skdefer").unwrap().unwrap()).unwrap().lines().count() <= MAX_DEFER_ENTRIES);
    }

    #[test]
    fn retry_requests_are_recorded_once_and_bounded() {
        let t = Tmp::new("skretry");
        let st = Store::create(t.fs(), IdentityKeyPair::generate(&mut rand::rng()), 1).unwrap().shared();
        assert!([retry_once(&st, "a", 1, 5).unwrap(), retry_once(&st, "a", 1, 5).unwrap(), retry_once(&st, "a", 2, 5).unwrap(), retry_once(&st, "a", 1, 6).unwrap()] == [true, false, true, true]);
        for i in 0..100 { retry_once(&st, "b", 1, i).unwrap(); }
        assert_eq!(String::from_utf8(get(&st, "skretry").unwrap().unwrap()).unwrap().lines().count(), MAX_RETRY_ENTRIES);
    }
}
