//! feature `sim-primary`: a fake primary device + a local stub of `PUT /v1/devices/link`.
//! Test infrastructure only. Nothing here touches the network; the stub validates the exact bytes
//! `flow::http_request` would have put on the wire and answers with a fake 200.
use crate::{flow, proto::ProvisionMessage, provisioning, Error};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use libsignal_protocol::{IdentityKeyPair, KeyPair, PublicKey};
use prost::Message;
use serde_json::Value;

pub const FAKE_CODE: &str = "SIM-provisioning-code";
pub const FAKE_ACI: &str = "aaaaaaaa-1111-4222-8333-444444444444";
pub const FAKE_PNI: &str = "bbbbbbbb-1111-4222-8333-555555555555";

/// What the simulated phone knows; the stub checks the 3DS's request against it.
pub struct SimPrimary {
    pub aci: IdentityKeyPair,
    pub pni: IdentityKeyPair,
    pub number: Option<String>,
    /// The phone's read-receipts setting the ProvisionMessage carries.
    pub read_receipts: Option<bool>,
}

impl SimPrimary {
    pub fn new<R: rand::Rng + rand::CryptoRng>(rng: &mut R, number: Option<&str>) -> Self {
        Self { aci: IdentityKeyPair::generate(rng), pni: IdentityKeyPair::generate(rng), number: number.map(Into::into), read_receipts: Some(true) }
    }

    /// A serialized ProvisionEnvelope encrypted to `to` (the 3DS's real ephemeral public key).
    pub fn envelope<R: rand::Rng + rand::CryptoRng>(&self, rng: &mut R, to: &PublicKey) -> Vec<u8> {
        let msg = ProvisionMessage {
            aci_identity_key_public: Some(self.aci.identity_key().serialize().to_vec()),
            aci_identity_key_private: Some(self.aci.private_key().serialize()),
            pni_identity_key_public: Some(self.pni.identity_key().serialize().to_vec()),
            pni_identity_key_private: Some(self.pni.private_key().serialize()),
            aci: Some(FAKE_ACI.into()),
            pni: Some(FAKE_PNI.into()),
            number: self.number.clone(),
            provisioning_code: Some(FAKE_CODE.into()),
            profile_key: Some(vec![0x42; 32]),
            read_receipts: self.read_receipts,
            provisioning_version: Some(1),
            account_entropy_pool: Some("s".repeat(64)),
            ..Default::default()
        };
        let eph = KeyPair::generate(rng);
        let mut iv = [0u8; 16];
        rng.fill_bytes(&mut iv);
        provisioning::encrypt_for_tests(&eph, &iv, to, &msg.encode_to_vec())
    }

    /// Stand-in for chat.signal.org: validate the raw HTTP request, return a raw 200 response.
    /// `Err` = the request is malformed (the caller surfaces it as a transport failure).
    pub fn stub_server(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        let e = |s: &str| Err(format!("stub: {s}"));
        let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else { return e("no header end") };
        let head = std::str::from_utf8(&raw[..end]).map_err(|_| "stub: head utf8")?;
        let body = &raw[end + 4..];
        let mut lines = head.split("\r\n");
        if lines.next() != Some("PUT /v1/devices/link HTTP/1.1") { return e("request line"); }
        let h = |n: &str| lines.clone().find_map(|l| l.split_once(": ").filter(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.to_string()));
        if h("host").as_deref() != Some(flow::HOST) { return e("host"); }
        if h("content-type").as_deref() != Some("application/json") { return e("content-type"); }
        if h("content-length").and_then(|v| v.parse::<usize>().ok()) != Some(body.len()) { return e("content-length"); }
        let auth = h("authorization").and_then(|a| a.strip_prefix("Basic ").map(String::from)).ok_or("stub: no basic auth")?;
        let auth = String::from_utf8(B64.decode(auth).map_err(|_| "stub: b64 auth")?).map_err(|_| "stub: auth utf8")?;
        let (user, pass) = auth.split_once(':').ok_or("stub: auth shape")?;
        if user != flow::auth_username(self.number.as_deref(), FAKE_ACI) { return e("auth username"); }
        if pass.len() != 24 || !pass.bytes().all(|c| c.is_ascii_alphanumeric()) { return e("password shape"); }

        let j: Value = serde_json::from_slice(body).map_err(|_| "stub: body json")?;
        if j["verificationCode"] != FAKE_CODE { return e("verificationCode"); }
        let aa = &j["accountAttributes"];
        let in_range = |v: &Value| v.as_u64().is_some_and(|n| (1..=16380).contains(&n));
        if aa["fetchesMessages"] != true || !in_range(&aa["registrationId"]) || !in_range(&aa["pniRegistrationId"]) { return e("accountAttributes"); }
        if aa["capabilities"] != serde_json::json!({"attachmentBackfill":false,"spqr":true,"usernameChangeSyncMessage":true}) { return e("capabilities"); }
        let name = crate::device_name::decrypt(aa["name"].as_str().unwrap_or_default(), self.aci.private_key());
        if name.as_deref().ok() != Some(flow::DEVICE_NAME) { return e("device name"); }
        for (field, ident, len) in [("aciSignedPreKey", &self.aci, 33), ("pniSignedPreKey", &self.pni, 33),
                                    ("aciPqLastResortPreKey", &self.aci, 1569), ("pniPqLastResortPreKey", &self.pni, 1569)] {
            let k = &j[field];
            let dec = |f: &str| B64.decode(k[f].as_str().unwrap_or_default()).unwrap_or_default();
            let (public, sig) = (dec("publicKey"), dec("signature"));
            if k["keyId"].as_u64().is_none() || public.len() != len || !ident.public_key().verify_signature(&public, &sig) {
                return e(field);
            }
        }
        let resp = format!(r#"{{"uuid":"{FAKE_ACI}","pni":"{FAKE_PNI}","deviceId":2}}"#);
        Ok(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}", resp.len()).into_bytes())
    }
}

/// Full simulated link: envelope -> decrypt -> build -> stub -> Account.
pub fn run<R: rand::Rng + rand::CryptoRng>(rng: &mut R, cipher: &provisioning::ProvisioningCipher, number: Option<&str>) -> Result<flow::Account, Error> {
    let sim = SimPrimary::new(rng, number);
    let env = sim.envelope(rng, &cipher.0.public_key);
    flow::complete_link(rng, cipher, &env, |req| sim.stub_server(req))
}

#[cfg(test)]
mod tests {
    use super::*;
    use provisioning::ProvisioningCipher;

    #[test]
    fn links_with_and_without_number() {
        let mut rng = rand::rng();
        for number in [Some("+34600000000"), None] {
            let cipher = ProvisioningCipher::generate(&mut rng);
            let a = run(&mut rng, &cipher, number).unwrap();
            assert_eq!((a.aci.as_str(), a.pni.as_str(), a.device_id), (FAKE_ACI, FAKE_PNI, 2));
            assert_eq!(a.number.as_deref(), number);
            let back = flow::Account::from_json(&a.to_json()).unwrap();
            assert_eq!(back.password, a.password);
            // stored identity round-trips into a usable keypair
            IdentityKeyPair::try_from(&*B64.decode(&back.aci_identity).unwrap()).unwrap();
        }
    }

    #[test]
    fn stub_rejects_bad_requests_and_errors_map() {
        let mut rng = rand::rng();
        let cipher = ProvisioningCipher::generate(&mut rng);
        let sim = SimPrimary::new(&mut rng, Some("+34600000000"));
        let env = sim.envelope(&mut rng, &cipher.0.public_key);
        // tampered request: stub says no, flow reports a transport error
        let r = flow::complete_link(&mut rng, &cipher, &env, |req| { let mut r = req.to_vec(); let n = r.len(); r[n - 40] ^= 1; sim.stub_server(&r) });
        assert!(matches!(r, Err(Error::Transport(_))));
        // wrong auth username
        let r = flow::complete_link(&mut rng, &cipher, &env, |req| {
            let s = String::from_utf8_lossy(req).replace("Basic ", "Basic AAAA");
            sim.stub_server(s.as_bytes())
        });
        assert!(matches!(r, Err(Error::Transport(_))));
        // server statuses
        for (st, ok) in [(403u16, "code"), (409, "downgrade"), (411, "limit"), (500, "unexpected")] {
            let r = flow::complete_link(&mut rng, &cipher, &env, |_| Ok(format!("HTTP/1.1 {st} X\r\nContent-Length: 0\r\n\r\n").into_bytes()));
            assert!(matches!(r, Err(Error::Link(s, m)) if s == st && m.contains(ok)), "{st}");
        }
        // garbage envelope never reaches the network
        let r = flow::complete_link(&mut rng, &cipher, &[1, 2, 3], |_| panic!("must not send"));
        assert!(r.is_err());
        // an envelope for someone else
        let other = ProvisioningCipher::generate(&mut rng);
        let r = flow::complete_link(&mut rng, &other, &env, |_| panic!("must not send"));
        assert!(matches!(r, Err(Error::BadMac)));
    }

    #[test]
    fn http_parsing() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\n!!!\r\n0\r\n\r\n";
        assert_eq!(flow::parse_response(chunked, false).unwrap().unwrap(), (200, b"hello!!!".to_vec()));
        assert!(flow::parse_response(&chunked[..chunked.len() - 5], false).unwrap().is_none());
        assert!(flow::parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", false).unwrap().is_none());
        assert_eq!(flow::parse_response(b"HTTP/1.1 204 N\r\n\r\nxyz", true).unwrap().unwrap().0, 204);
        assert!(flow::parse_response(b"garbage", true).is_err());
    }
}
