//! Builder for the `PUT /v1/devices/link` JSON body (LSR push_service/linking.rs + pre_keys.rs entities).
//! Auth (HTTP Basic) is the caller's job. Nothing is sent here.
use crate::{device_name, Error};
use base64::{engine::general_purpose::STANDARD, Engine};
use libsignal_protocol::{
    kem, GenericSignedPreKey, IdentityKeyPair, KeyPair, KyberPreKeyId, KyberPreKeyRecord, SignedPreKeyId,
    SignedPreKeyRecord, Timestamp,
};
use serde::Serialize;

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub attachment_backfill: bool,
    pub spqr: bool,
    pub username_change_sync_message: bool,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AccountAttributes {
    pub fetches_messages: bool,
    pub name: String,
    pub registration_id: u32,
    pub pni_registration_id: u32,
    pub capabilities: Capabilities,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PreKeyEntity {
    pub key_id: u32,
    pub public_key: String,
    pub signature: String,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct LinkRequest {
    pub verification_code: String,
    pub account_attributes: AccountAttributes,
    pub aci_signed_pre_key: PreKeyEntity,
    pub pni_signed_pre_key: PreKeyEntity,
    pub aci_pq_last_resort_pre_key: PreKeyEntity,
    pub pni_pq_last_resort_pre_key: PreKeyEntity,
}

/// Private halves the caller must persist after a successful link.
pub struct LinkKeys {
    pub aci_signed: SignedPreKeyRecord,
    pub pni_signed: SignedPreKeyRecord,
    pub aci_kyber: KyberPreKeyRecord,
    pub pni_kyber: KyberPreKeyRecord,
}

pub struct LinkInput<'a> {
    pub provisioning_code: &'a str,
    pub device_name: &'a str,
    pub aci_identity: &'a IdentityKeyPair,
    pub pni_identity: &'a IdentityKeyPair,
    pub registration_id: u32,
    pub pni_registration_id: u32,
}

fn signed<R: rand::Rng + rand::CryptoRng>(rng: &mut R, id: &IdentityKeyPair) -> Result<SignedPreKeyRecord, Error> {
    let kp = KeyPair::generate(rng);
    let sig = id.private_key().calculate_signature(&kp.public_key.serialize(), rng).map_err(|_| Error::BadKey)?;
    Ok(SignedPreKeyRecord::new(SignedPreKeyId::from(1), now(), &kp, &sig))
}

fn kyber(id: &IdentityKeyPair) -> Result<KyberPreKeyRecord, Error> {
    Ok(KyberPreKeyRecord::generate(kem::KeyType::Kyber1024, KyberPreKeyId::from(1), id.private_key())?)
}

fn now() -> Timestamp {
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
    Timestamp::from_epoch_millis(ms as u64)
}

fn entity(id: u32, public: &[u8], sig: &[u8]) -> PreKeyEntity {
    PreKeyEntity { key_id: id, public_key: STANDARD.encode(public), signature: STANDARD.encode(sig) }
}

pub fn build<R: rand::Rng + rand::CryptoRng>(rng: &mut R, i: &LinkInput) -> Result<(LinkRequest, LinkKeys), Error> {
    let keys = LinkKeys {
        aci_signed: signed(rng, i.aci_identity)?,
        pni_signed: signed(rng, i.pni_identity)?,
        aci_kyber: kyber(i.aci_identity)?,
        pni_kyber: kyber(i.pni_identity)?,
    };
    let ec = |r: &SignedPreKeyRecord| -> Result<PreKeyEntity, Error> {
        Ok(entity(r.id()?.into(), &r.public_key()?.serialize(), &r.signature()?))
    };
    let pq = |r: &KyberPreKeyRecord| -> Result<PreKeyEntity, Error> {
        Ok(entity(r.id()?.into(), &r.public_key()?.serialize(), &r.signature()?))
    };
    let req = LinkRequest {
        verification_code: i.provisioning_code.into(),
        account_attributes: AccountAttributes {
            fetches_messages: true,
            name: device_name::encrypt(rng, i.device_name, i.aci_identity.public_key())?,
            registration_id: i.registration_id,
            pni_registration_id: i.pni_registration_id,
            // keep in sync with Signal-Desktop (LSR linking.rs:28)
            capabilities: Capabilities { attachment_backfill: false, spqr: true, username_change_sync_message: true },
        },
        aci_signed_pre_key: ec(&keys.aci_signed)?,
        pni_signed_pre_key: ec(&keys.pni_signed)?,
        aci_pq_last_resort_pre_key: pq(&keys.aci_kyber)?,
        pni_pq_last_resort_pre_key: pq(&keys.pni_kyber)?,
    };
    Ok((req, keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn b64(v: &Value) -> Vec<u8> {
        STANDARD.decode(v.as_str().unwrap()).unwrap()
    }

    #[test]
    fn body_shape_and_signatures() {
        let mut rng = rand::rng();
        let (aci, pni) = (IdentityKeyPair::generate(&mut rng), IdentityKeyPair::generate(&mut rng));
        let (req, _keys) = build(&mut rng, &LinkInput {
            provisioning_code: "code-1", device_name: "3DS", aci_identity: &aci, pni_identity: &pni,
            registration_id: 1234, pni_registration_id: 4321,
        }).unwrap();
        let j: Value = serde_json::to_value(&req).unwrap();
        assert_eq!(j["verificationCode"], "code-1");
        let aa = &j["accountAttributes"];
        assert_eq!(aa["fetchesMessages"], true);
        assert_eq!((&aa["registrationId"], &aa["pniRegistrationId"]), (&Value::from(1234), &Value::from(4321)));
        assert_eq!(aa["capabilities"], serde_json::json!({"attachmentBackfill":false,"spqr":true,"usernameChangeSyncMessage":true}));
        assert_eq!(device_name::decrypt(aa["name"].as_str().unwrap(), aci.private_key()).unwrap(), "3DS");
        for (field, ident, len) in [
            ("aciSignedPreKey", &aci, 33), ("pniSignedPreKey", &pni, 33),
            ("aciPqLastResortPreKey", &aci, 1569), ("pniPqLastResortPreKey", &pni, 1569),
        ] {
            let k = &j[field];
            assert!(k["keyId"].is_u64());
            let (public, sig) = (b64(&k["publicKey"]), b64(&k["signature"]));
            assert_eq!(public.len(), len, "{field}");
            assert!(ident.public_key().verify_signature(&public, &sig), "{field} sig");
            // and NOT valid under the other identity
            let other = if std::ptr::eq(ident, &aci) { &pni } else { &aci };
            assert!(!other.public_key().verify_signature(&public, &sig));
        }
    }
}
