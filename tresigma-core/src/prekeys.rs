//! One-time prekey replenishment payloads (`PUT /v2/keys?identity=aci`, REST shape from LSR e71e575^ pre_keys.rs).
//! Unverified: production may have moved this to gRPC (docs/linking-protocol.md 0.1).
use crate::{store::{block_on, Storage, Store}, Error};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use libsignal_protocol::{kem, GenericSignedPreKey, IdentityKeyStore, KeyPair, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore};
use serde::{Deserialize, Serialize};

pub const UPLOAD_PATH: &str = "/v2/keys?identity=aci";
pub const STATUS_PATH: &str = "/v2/keys?identity=aci";
pub const BATCH: u32 = 100;
/// What the app uploads when a pool is low: 20 Kyber1024 keygens are ~seconds on ARM11, 100 are not.
pub const SMALL_BATCH: u32 = 20;
pub const REFRESH_BELOW: u32 = 10;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Ec { key_id: u32, public_key: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Pq { key_id: u32, public_key: String, signature: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Upload { identity_key: String, pre_keys: Vec<Ec>, pq_pre_keys: Vec<Pq> }

/// Generate `ec` one-time EC and `pq` one-time Kyber1024 prekeys, persist the private halves, and return the JSON body.
/// Keys are saved before upload: an unuploaded key is harmless, an uploaded-but-unsaved one would break first contact.
/// RAM: each Kyber record is ~4.8 KB, built and written one at a time; 100 of them take a few seconds on ARM11 (est).
pub fn build_upload<S: Storage, R: rand::Rng + rand::CryptoRng>(store: &mut Store<S>, rng: &mut R, ec: u32, pq: u32) -> Result<Vec<u8>, Error> {
    let pair = block_on(store.identity.get_identity_key_pair())?;
    let (mut pre_keys, mut pq_pre_keys) = (vec![], vec![]);
    let first = store.alloc_ids(0, ec)?;
    for id in first..first + ec {
        let r = PreKeyRecord::new(PreKeyId::from(id), &KeyPair::generate(rng));
        block_on(store.pre_key.save_pre_key(PreKeyId::from(id), &r))?;
        pre_keys.push(Ec { key_id: id, public_key: B64.encode(r.public_key()?.serialize()) });
    }
    let first = store.alloc_ids(1, pq)?;
    for id in first..first + pq {
        let r = KyberPreKeyRecord::generate(kem::KeyType::Kyber1024, KyberPreKeyId::from(id), pair.private_key())?;
        block_on(store.kyber.save_kyber_pre_key(KyberPreKeyId::from(id), &r))?;
        pq_pre_keys.push(Pq { key_id: id, public_key: B64.encode(r.public_key()?.serialize()), signature: B64.encode(r.signature()?) });
    }
    Ok(serde_json::to_vec(&Upload { identity_key: B64.encode(pair.identity_key().serialize()), pre_keys, pq_pre_keys }).expect("plain struct"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status { count: u32, pq_count: u32 }

/// Parse `GET /v2/keys?identity=aci` (`{count, pqCount}`): true when either pool is below `REFRESH_BELOW`.
pub fn needs_replenish(status_json: &[u8]) -> Result<bool, Error> {
    let s: Status = serde_json::from_slice(status_json).map_err(|_| Error::BadMessage("prekey status"))?;
    Ok(s.count < REFRESH_BELOW || s.pq_count < REFRESH_BELOW)
}
