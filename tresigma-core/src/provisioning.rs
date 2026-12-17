//! ProvisioningCipher: decrypt ProvisionEnvelope (ours = the 3DS, secondary device).
//! Wire: body = 0x01 || IV(16) || AES-256-CBC-PKCS7 || HMAC-SHA256(0x01||IV||ct)(32);
//! keys = HKDF-SHA256(salt none, info "TextSecure Provisioning Message", ECDH) -> 32 AES || 32 MAC.
use crate::{proto::{ProvisionEnvelope, ProvisionMessage}, Error};
use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
#[cfg(any(test, feature = "sim-primary"))]
use aes::cipher::BlockModeEncrypt;
use hmac::{Hmac, KeyInit, Mac};
use libsignal_protocol::{KeyPair, PublicKey};
use prost::Message;
use sha2::Sha256;

const VERSION: u8 = 1;

fn derive(agreement: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut okm = [0u8; 64];
    hkdf::Hkdf::<Sha256>::new(None, agreement)
        .expand(b"TextSecure Provisioning Message", &mut okm)
        .expect("64 bytes is valid");
    (okm[..32].try_into().unwrap(), okm[32..].try_into().unwrap())
}

fn mac(key: &[u8; 32]) -> Hmac<Sha256> {
    Hmac::<Sha256>::new_from_slice(key).expect("any key length")
}

/// Our ephemeral keypair; `public_key().serialize()` (33 B, 0x05-prefixed) goes in the QR.
pub struct ProvisioningCipher(pub KeyPair);

impl ProvisioningCipher {
    pub fn generate<R: rand::Rng + rand::CryptoRng>(rng: &mut R) -> Self {
        Self(KeyPair::generate(rng))
    }

    /// `envelope` = serialized ProvisionEnvelope as received in the `PUT /v1/message` body.
    pub fn decrypt(&self, envelope: &[u8]) -> Result<ProvisionMessage, Error> {
        let env = ProvisionEnvelope::decode(envelope).map_err(|_| Error::Protobuf)?;
        let their = PublicKey::deserialize(env.public_key.as_deref().unwrap_or_default())
            .map_err(|_| Error::BadKey)?;
        let body = env.body.as_deref().unwrap_or_default();
        // ver(1) + iv(16) + at least one cbc block(16) + tag(32)
        if body.len() < 1 + 16 + 16 + 32 {
            return Err(Error::BadBody);
        }
        if body[0] != VERSION {
            return Err(Error::BadVersion(body[0]));
        }
        let (signed, tag) = body.split_at(body.len() - 32);
        let (iv, ct) = signed[1..].split_at(16);
        let iv: &[u8; 16] = iv.try_into().expect("16 bytes");
        let agreement = self.0.private_key.calculate_agreement(&their).map_err(|_| Error::BadKey)?;
        let (k_enc, k_mac) = derive(&agreement);
        let mut m = mac(&k_mac);
        m.update(signed);
        m.verify_slice(tag).map_err(|_| Error::BadMac)?; // constant time
        let mut buf = ct.to_vec();
        let pt = cbc::Decryptor::<aes::Aes256>::new(&k_enc.into(), iv.into())
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|_| Error::BadPadding)?;
        ProvisionMessage::decode(&*pt).map_err(|_| Error::Protobuf)
    }
}

/// Primary-device side. Test vectors / sim-primary only; never used by a real build.
#[cfg(any(test, feature = "sim-primary"))]
pub fn encrypt_for_tests(eph: &KeyPair, iv: &[u8; 16], to: &PublicKey, pt: &[u8]) -> Vec<u8> {
    let agreement = eph.private_key.calculate_agreement(to).unwrap();
    let (k_enc, k_mac) = derive(&agreement);
    let ct = cbc::Encryptor::<aes::Aes256>::new(&k_enc.into(), iv.into()).encrypt_padded_vec::<Pkcs7>(pt);
    let mut m = mac(&k_mac);
    m.update(&[VERSION]);
    m.update(iv);
    m.update(&ct);
    let body = [&[VERSION][..], iv, &ct, &m.finalize().into_bytes()].concat();
    ProvisionEnvelope { public_key: Some(eph.public_key.serialize().to_vec()), body: Some(body) }.encode_to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_protocol::PrivateKey;

    #[test]
    fn roundtrip_full_message() {
        let mut rng = rand::rng();
        let me = ProvisioningCipher::generate(&mut rng);
        let aci_kp = KeyPair::generate(&mut rng);
        let msg = ProvisionMessage {
            aci_identity_key_public: Some(aci_kp.public_key.serialize().to_vec()),
            aci_identity_key_private: Some(aci_kp.private_key.serialize()),
            aci: Some("11111111-2222-3333-4444-555555555555".into()),
            pni: Some("66666666-7777-8888-9999-000000000000".into()),
            number: Some("+34600000000".into()),
            provisioning_code: Some("abc123".into()),
            profile_key: Some(vec![7; 32]),
            read_receipts: Some(true),
            provisioning_version: Some(1),
            account_entropy_pool: Some("a".repeat(64)),
            ..Default::default()
        };
        let eph = KeyPair::generate(&mut rng);
        let env = encrypt_for_tests(&eph, &[9; 16], &me.0.public_key, &msg.encode_to_vec());
        assert_eq!(me.decrypt(&env).unwrap(), msg);
    }

    #[test]
    fn tamper_and_wrong_key_rejected() {
        let mut rng = rand::rng();
        let me = ProvisioningCipher::generate(&mut rng);
        let eph = KeyPair::generate(&mut rng);
        let env = encrypt_for_tests(&eph, &[1; 16], &me.0.public_key, b"hello world, more than a block");
        let parsed = ProvisionEnvelope::decode(&*env).unwrap();
        for i in 1..parsed.body().len() {
            let mut p = parsed.clone();
            p.body.as_mut().unwrap()[i] ^= 1;
            assert!(matches!(me.decrypt(&p.encode_to_vec()), Err(Error::BadMac)), "byte {i}");
        }
        let mut p = parsed.clone();
        p.body.as_mut().unwrap()[0] = 2;
        assert!(matches!(me.decrypt(&p.encode_to_vec()), Err(Error::BadVersion(2))));
        let other = ProvisioningCipher::generate(&mut rng);
        assert!(matches!(other.decrypt(&env), Err(Error::BadMac)));
        assert!(matches!(me.decrypt(&[0xff]), Err(Error::Protobuf)));
        // valid-looking but undecodable ProvisionMessage -> Protobuf error, not panic
        let env = encrypt_for_tests(&eph, &[1; 16], &me.0.public_key, &[0xff, 0xff]);
        assert!(matches!(me.decrypt(&env), Err(Error::Protobuf)));
    }

    /// Known-answer vectors generated from Signal-Android, copied from libsignal rust/provisioning/src/lib.rs.
    /// (recipient_priv, eph_priv, iv, plaintext, envelope hex)
    const KAT: &[(&str, &str, &str, &str, &str)] = &[
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e5f","202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e7f","404142434445464748494a4b4c4d4e4f","hello",
         "0a2105358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254124101404142434445464748494a4b4c4d4e4fae19d8479dfdce2c5b857cf5b341d2bd25d9da38b696b6a5cf137429541e6e1fc7add297d768b2b1a3220e5bbfb8a42d"),
        ("00030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2061","20232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041","42434445464748494a4b4c4d4e4f5051","hello, world!!!",
         "0a210586c15a1119201d2a9a6023aceeaf49664a54186ad2db465845331707b6da2b0d12410142434445464748494a4b4c4d4e4f5051e761cf0561eaccc5957d1cd34336ccbcdc3738d8c472d2d1b8f094c163d954c5838fa697e9cd42ae48df90e130c73d7d"),
    ];

    #[test]
    fn known_answers() {
        for (rsk, esk, iv, pt, env_hex) in KAT {
            let kp = |h: &str| KeyPair::try_from(PrivateKey::deserialize(&hex::decode(h).unwrap()).unwrap()).unwrap();
            let (recip, eph) = (kp(rsk), kp(esk));
            let iv: [u8; 16] = hex::decode(iv).unwrap().try_into().unwrap();
            let expected = hex::decode(env_hex).unwrap();
            assert_eq!(encrypt_for_tests(&eph, &iv, &recip.public_key, pt.as_bytes()), expected);
            // raw plaintext isn't a ProvisionMessage, so check the lower layer through the same keys
            let parsed = ProvisionEnvelope::decode(&*expected).unwrap();
            let body = parsed.body();
            let agreement = recip.private_key.calculate_agreement(&PublicKey::deserialize(parsed.public_key()).unwrap()).unwrap();
            let (k_enc, k_mac) = derive(&agreement);
            let mut m = mac(&k_mac);
            m.update(&body[..body.len() - 32]);
            m.verify_slice(&body[body.len() - 32..]).unwrap();
            let mut buf = body[17..body.len() - 32].to_vec();
            let out = cbc::Decryptor::<aes::Aes256>::new(&k_enc.into(), (&iv).into()).decrypt_padded::<Pkcs7>(&mut buf).unwrap();
            assert_eq!(out, pt.as_bytes());
        }
    }
}
