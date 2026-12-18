//! Groups V2, receive side: group identity from the master key, the persisted Sender Key store, and the "no key yet" deferral policy.
//!
//! Identity: `GroupSecretParams::derive_from_master_key` (libsignal rust/zkgroup/src/api/groups/group_params.rs) is
//! `Sho("Signal_ZKGroup_20200424_GroupMasterKey_GroupSecretParams_DeriveFromMasterKey", master_key)` and the FIRST 32 squeezed
//! bytes are the group identifier (`GroupIdentifierBytes`). We reproduce exactly that with `poksho` (already a dependency) instead of pulling zkgroup in.
//!
//! Sender keys: records live in `sk/<aci>.<device>.<distribution id, 32 hex>` through the same `put`/`get` as everything else
//! (so they are encrypted by `EncStorage` on the console). Bounded: a record above `MAX_RECORD` is refused and at most `MAX_KEYS`
//! files are kept (shortcut: when full, an arbitrary old one is dropped instead of true LRU; the sender re-distributes on demand).
use crate::store::{get, ioe, put, Shared, Storage};
use async_trait::async_trait;
use libsignal_protocol::{error::Result as SResult, ProtocolAddress, SenderKeyRecord, SenderKeyStore, SignalProtocolError};
use poksho::{ShoApi, ShoHmacSha256};
use uuid::Uuid;

pub const MASTER_KEY_LEN: usize = 32;
const MAX_RECORD: usize = 192 * 1024;
const MAX_KEYS: usize = 256;
/// How many times the server may hand us the same sender-key message we cannot open yet before we ack and drop it
/// (each delivery = one websocket connection; see `receive::handle_frame`).
pub const MAX_DEFERRALS: u32 = 3;
const MAX_DEFER_ENTRIES: usize = 48;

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
        let have = self.0.borrow().list("sk").map_err(ioe)?;
        if have.len() >= MAX_KEYS && !have.iter().any(|f| p.ends_with(f.as_str())) {
            if let Some(old) = have.iter().find(|f| !f.ends_with(".tmp")) { self.0.borrow_mut().remove(&format!("sk/{old}")).map_err(ioe)?; }
        }
        put(&self.0, &p, &b).map_err(ioe)
    }
    async fn load_sender_key(&mut self, sender: &ProtocolAddress, id: Uuid) -> SResult<Option<SenderKeyRecord>> {
        get(&self.0, &path(sender, id)?).map_err(ioe)?.map(|b| SenderKeyRecord::deserialize(&b)).transpose()
    }
}

/// Count one more delivery of the not-yet-decryptable message `key` (server guid) and return how many times we have seen it.
/// Persisted in `skdefer` (`<key> <count>` lines, newest last, at most `MAX_DEFER_ENTRIES`).
pub fn defer_bump<S: Storage>(st: &Shared<S>, key: &str) -> std::io::Result<u32> {
    let key: String = key.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(64).collect();
    let raw = get(st, "skdefer")?.unwrap_or_default();
    let mut v: Vec<(String, u32)> = String::from_utf8_lossy(&raw).lines().filter_map(|l| { let (k, n) = l.split_once(' ')?; Some((k.to_string(), n.parse().ok()?)) }).collect();
    let n = match v.iter().position(|(k, _)| *k == key) { Some(i) => { let mut e = v.remove(i); e.1 += 1; let n = e.1; v.push(e); n } None => { v.push((key, 1)); 1 } };
    let skip = v.len().saturating_sub(MAX_DEFER_ENTRIES);
    put(st, "skdefer", v[skip..].iter().map(|(k, n)| format!("{k} {n}\n")).collect::<String>().as_bytes())?;
    Ok(n)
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

    #[test]
    fn store_is_bounded_and_defer_counter_persists() {
        let mut rng = rand::rng();
        let t = Tmp::new("skcap");
        let mut s = Store::create(t.fs(), IdentityKeyPair::generate(&mut rng), 1).unwrap();
        for i in 0..MAX_KEYS + 10 {
            let addr = ProtocolAddress::new(format!("aaaaaaaa-1111-4222-8333-{i:012}"), DeviceId::new(1).unwrap());
            block_on(create_sender_key_distribution_message(&addr, Uuid::from_u128(i as u128), &mut s.sender, &mut rng)).unwrap();
        }
        assert_eq!(s.count("sk"), MAX_KEYS);
        let st = s.shared();
        assert_eq!([defer_bump(&st, "guid-1").unwrap(), defer_bump(&st, "guid-1").unwrap(), defer_bump(&st, "guid-2").unwrap()], [1, 2, 1]);
        for i in 0..100 { defer_bump(&st, &format!("g{i}")).unwrap(); }
        assert!(String::from_utf8(get(&st, "skdefer").unwrap().unwrap()).unwrap().lines().count() <= MAX_DEFER_ENTRIES);
    }
}
