//! Device name encryption (LSR account_manager.rs:721; Signal-Android DeviceNameCipher).
//! master = ECDH(eph, aciIdentityPublic); k1=HMAC(master,"auth"); siv=HMAC(k1,name)[..16];
//! k2=HMAC(master,"cipher"); ck=HMAC(k2,siv); ct=AES-256-CTR(ck, iv=0, name).
use crate::{proto::DeviceName, Error};
use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use libsignal_protocol::{KeyPair, PrivateKey, PublicKey};
use prost::Message;
use sha2::Sha256;

type Ctr = ctr::Ctr128BE<aes::Aes256>;

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Returns the base64 (padded) DeviceName protobuf, as sent in accountAttributes.name.
pub fn encrypt<R: rand::Rng + rand::CryptoRng>(rng: &mut R, name: &str, aci_identity_public: &PublicKey) -> Result<String, Error> {
    use base64::Engine;
    let eph = KeyPair::generate(rng);
    let master = eph.private_key.calculate_agreement(aci_identity_public).map_err(|_| Error::BadKey)?;
    let siv = hmac(&hmac(&master, b"auth"), name.as_bytes());
    let siv = &siv[..16];
    let ck = hmac(&hmac(&master, b"cipher"), siv);
    let mut ct = name.as_bytes().to_vec();
    Ctr::new(&ck.into(), &[0u8; 16].into()).apply_keystream(&mut ct);
    let dn = DeviceName {
        ephemeral_public: Some(eph.public_key.serialize().to_vec()),
        synthetic_iv: Some(siv.to_vec()),
        ciphertext: Some(ct),
    };
    Ok(base64::engine::general_purpose::STANDARD.encode(dn.encode_to_vec()))
}

/// Decrypt with the ACI identity private key; verifies the synthetic IV.
pub fn decrypt(b64: &str, aci_identity_private: &PrivateKey) -> Result<String, Error> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| Error::Protobuf)?;
    let dn = DeviceName::decode(&*raw).map_err(|_| Error::Protobuf)?;
    let eph = PublicKey::deserialize(dn.ephemeral_public()).map_err(|_| Error::BadKey)?;
    let master = aci_identity_private.calculate_agreement(&eph).map_err(|_| Error::BadKey)?;
    let ck = hmac(&hmac(&master, b"cipher"), dn.synthetic_iv());
    let mut pt = dn.ciphertext().to_vec();
    Ctr::new(&ck.into(), &[0u8; 16].into()).apply_keystream(&mut pt);
    let mut m = Hmac::<Sha256>::new_from_slice(&hmac(&master, b"auth")).unwrap();
    m.update(&pt);
    // constant-time check of the synthetic IV (must be exactly 16 bytes)
    if dn.synthetic_iv().len() != 16 || m.verify_truncated_left(dn.synthetic_iv()).is_err() {
        return Err(Error::BadMac);
    }
    String::from_utf8(pt).map_err(|_| Error::BadPadding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let mut rng = rand::rng();
        let id = KeyPair::generate(&mut rng);
        for name in ["3DS de Alex", "", "ñandú 🎮"] {
            let enc = encrypt(&mut rng, name, &id.public_key).unwrap();
            assert_eq!(decrypt(&enc, &id.private_key).unwrap(), name);
        }
        let enc = encrypt(&mut rng, "x3ds", &id.public_key).unwrap();
        assert!(decrypt(&enc, &KeyPair::generate(&mut rng).private_key).is_err());
        use base64::Engine;
        let mut dn = DeviceName::decode(&*base64::engine::general_purpose::STANDARD.decode(&enc).unwrap()).unwrap();
        dn.ciphertext.as_mut().unwrap()[0] ^= 1;
        let bad = base64::engine::general_purpose::STANDARD.encode(dn.encode_to_vec());
        assert!(matches!(decrypt(&bad, &id.private_key), Err(Error::BadMac)));
    }
}
