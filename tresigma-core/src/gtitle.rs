//! Group titles (Groups v2, read only). Pure steps, one bounded piece of work each; the engine (engine.rs `gt_step`) runs ONE per idle tick:
//!   A `receive`      verify the server's day credential (once a day, see `CRED_PATH` / `parse_credentials`)
//!   B `authorization` present it for one group -> HTTP Basic header
//!   C the HTTPS GET to storage.signal.org (engine, `Bg::Gt`)
//!   D `parse_group`   protobuf + `GroupSecretParams::decrypt_blob_with_padding` + sanitising
//! Sources and what is NOT verified against the real server: docs/group-titles.md.
//!
//! Per-group record `gt/<64 hex of the group id>` (through the encrypted store): master key (32) | highest revision seen in a message (u32 BE) |
//! revision of the cached title (u32 BE) | state (0 unknown, 1 titled, 2 refused: 403/404) | title (UTF-8).
use crate::{send::B64, store::{get, put, Shared, Storage}};
use base64::Engine as _;
use zkgroup::{auth::{AuthCredentialWithPni, AuthCredentialWithPniResponse}, groups::{GroupMasterKey, GroupSecretParams}, ServerPublicParams, Timestamp};

/// Production `ServerPublicParams` (base64). Copied verbatim from Signal-Android `app/build.gradle.kts` (`ZKGROUP_SERVER_PUBLIC_PARAMS`, release
/// build type, blob c05596c6 of that file) and identical to Signal-Desktop `config/production.json` `serverPublicParams`.
pub const PROD_PARAMS_B64: &str = "AMhf5ywVwITZMsff/eCyudZx9JDmkkkbV6PInzG4p8x3VqVJSFiMvnvlEKWuRob/1eaIetR31IYeAbm0NdOuHH8Qi+Rexi1wLlpzIo1gstHWBfZzy1+qHRV5A4TqPp15YzBPm0WSggW6PbSn+F4lf57VCnHF7p8SvzAA2ZZJPYJURt8X7bbg+H3i+PEjH9DXItNEqs2sNcug37xZQDLm7X36nOoGPs54XsEGzPdEV+itQNGUFEjY6X9Uv+Acuks7NpyGvCoKxGwgKgE5XyJ+nNKlyHHOLb6N1NuHyBrZrgtY/JYJHRooo5CEqYKBqdFnmbTVGEkCvJKxLnjwKWf+fEPoWeQFj5ObDjcKMZf2Jm2Ae69x+ikU5gBXsRmoF94GXTLfN0/vLt98KDPnxwAQL9j5V1jGOY8jQl6MLxEs56cwXN0dqCnImzVH3TZT1cJ8SW1BRX6qIVxEzjsSGx3yxF3suAilPMqGRp4ffyopjMD1JXiKR2RwLKzizUe5e8XyGOy9fplzhw3jVzTRyUZTRSZKkMLWcQ/gv0E4aONNqs4P+NameAZYOD12qRkxosQQP5uux6B2nRyZ7sAV54DgFyLiRcq1FvwKw2EPQdk4HDoePrO/RNUbyNddnM/mMgj4FW65xCoT1LmjrIjsv/Ggdlx46ueczhMgtBunx1/w8k8V+l8LVZ8gAT6wkU5J+DPQalQguMg12Jzug3q4TbdHiGCmD9EunCwOmsLuLJkz6EcSYXtrlDEnAM+hicw7iergYLLlMXpfTdGxJCWJmP4zqUFeTTmsmhsjGBt7NiEB/9pFFEB3pSbf4iiUukw63Eo8Aqnf4iwob6X1QviCWuc8t0LUlT9vALgh/f2DPVOOmR0RW6bgRvc7DSF20V/omg+YBw==";
pub const HOST: &str = "storage.signal.org";
const DAY: u64 = 86_400;
const MAX_TITLE_CHARS: usize = 60;
/// Largest `GET /v2/groups/` answer we keep in memory (a 1000-member group is a few hundred KB).
pub const MAX_BODY: usize = 1 << 20;

pub fn params_from_b64(s: &str) -> Result<ServerPublicParams, String> {
    zkgroup::deserialize::<ServerPublicParams>(&B64.decode(s).map_err(|_| "server params: base64")?).map_err(|_| "server params: format".to_string())
}
/// The parameters credentials are checked against: production ones; the `sim-primary` test build uses the simulated server's.
pub fn server_params() -> Result<ServerPublicParams, String> {
    #[cfg(feature = "sim-primary")]
    { Ok(crate::sim_net::sim_server_secret().get_public_params()) }
    #[cfg(not(feature = "sim-primary"))]
    { params_from_b64(PROD_PARAMS_B64) }
}

pub fn day_of(now_s: u64) -> u64 { now_s / DAY * DAY }
/// `GET` on the authenticated websocket. `v101`/`zkcCredential` are what Signal-Desktop sends (WebAPI.preload.ts `getGroupCredentials`).
pub fn cred_path(day: u64) -> String { format!("/v1/certificate/auth/group?redemptionStartSeconds={day}&redemptionEndSeconds={}&v101=true&zkcCredential=true", day + 7 * DAY) }
/// A credential for `day` is accepted by the server from `day - 1 d` to `day + 2 d`; we reuse it from `day` for 2 days.
pub fn cred_usable(cred_day: u64, now_s: u64) -> bool { now_s >= cred_day && now_s < cred_day + 2 * DAY }

/// `{"credentials":[{"credential":"<b64>","redemptionTime":<secs>}...],"pni":"<uuid>"}` -> (the response bytes for exactly `day`, pni if sent).
pub fn parse_credentials(json: &[u8], day: u64) -> Result<(Vec<u8>, Option<String>), String> {
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|_| "credenciales: JSON")?;
    let c = v["credentials"].as_array().and_then(|a| a.iter().find(|c| c["redemptionTime"].as_u64() == Some(day))).ok_or("credenciales: sin el dia de hoy")?;
    let b = B64.decode(c["credential"].as_str().ok_or("credenciales: sin credential")?).map_err(|_| "credenciales: base64")?;
    Ok((b, v["pni"].as_str().map(|p| p.trim_start_matches("PNI:").to_string())))
}

/// Step A (about one verification proof): the serialized `AuthCredentialWithPni`.
pub fn receive(params: &ServerPublicParams, aci: &str, pni: &str, day: u64, resp: &[u8]) -> Result<Vec<u8>, String> {
    let id = |s: &str| uuid::Uuid::parse_str(s.trim_start_matches("PNI:")).map_err(|_| "aci/pni invalido".to_string());
    let r = AuthCredentialWithPniResponse::new(resp).map_err(|_| "credencial: formato")?;
    let c = r.receive(params, id(aci)?.into(), id(pni)?.into(), Timestamp::from_epoch_seconds(day)).map_err(|_| "credencial: no verifica")?;
    Ok(zkgroup::serialize(&c))
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
/// Step B (the presentation proof; the expensive one): `Basic base64(hex(GroupPublicParams) ":" hex(presentation))`, Signal's `GroupsV2AuthorizationString`.
pub fn authorization(params: &ServerPublicParams, cred: &[u8], mk: &[u8; 32], randomness: [u8; 32]) -> Result<String, String> {
    let c = AuthCredentialWithPni::new(cred).map_err(|_| "credencial guardada: formato")?;
    let gp = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*mk));
    let pres = c.present(params, &gp, randomness);
    let user = hex(&zkgroup::serialize(&gp.get_public_params()));
    Ok(format!("Basic {}", B64.encode(format!("{user}:{}", hex(&zkgroup::serialize(&pres))))))
}
/// The request for the HTTP/1.0 reader of attach.rs (no chunking). `auth` is a secret for the day: never logged.
pub fn request(auth: &str) -> Vec<u8> {
    format!("GET /v2/groups/ HTTP/1.0\r\nHost: {HOST}\r\nAuthorization: {auth}\r\nUser-Agent: tresigma/0.1\r\nAccept: application/x-protobuf\r\n\r\n").into_bytes()
}

/// Display text of an untrusted title (any member can set it): no control / bidi / zero-width characters, trimmed, at most 60 chars.
pub fn clean_title(t: &str) -> String {
    let s: String = t.chars().filter(|c| !c.is_control() && !matches!(*c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0x061C | 0xFEFF)).take(MAX_TITLE_CHARS).collect();
    s.trim().to_string()
}

/// Step D: `GroupResponse` -> (title, revision). Only field 1 of the response is read: `group_send_endorsements_response` is never parsed.
/// Largest group we fan a message out to (one envelope per member); bigger groups are refused, their member list is not even decrypted.
pub const MAX_MEMBERS: usize = 50;
pub const MEMBERS_UNKNOWN: &str = "Miembros del grupo aun no cargados";
pub const TOO_BIG: &str = "Grupo con mas de 50 miembros: no se puede escribir";

/// What a `GET /v2/groups/` answer tells us: (title, revision, members' ACIs unless the group exceeds `MAX_MEMBERS` -> None).
pub type Parsed = (String, u32, Option<Vec<String>>);
pub fn parse_group(body: &[u8], mk: &[u8; 32]) -> Result<Parsed, String> {
    use prost::Message as _;
    let g = crate::groups_pb::GroupResponse::decode(body).map_err(|_| "grupo: protobuf")?.group.ok_or("grupo: vacio")?;
    let gp = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*mk));
    // members: pending/banned lists are not read; only full members (`Member.userId` = UuidCiphertext) get messages
    let members = (g.members.len() <= MAX_MEMBERS).then(|| g.members.iter().filter_map(|m| {
        let ct: zkgroup::groups::UuidCiphertext = zkgroup::deserialize(&m.user_id).ok()?;
        match gp.decrypt_service_id(ct).ok()? { libsignal_core::ServiceId::Aci(a) => Some(uuid::Uuid::from(a).to_string()), _ => None }
    }).collect::<Vec<_>>());
    if g.title.is_empty() { return Ok((String::new(), g.version, members)); }
    // Signal-Android: ClientZkGroupCipher.decryptBlob -> Native.GroupSecretParams_DecryptBlobWithPadding
    let blob = gp.decrypt_blob_with_padding(&g.title).map_err(|_| "grupo: titulo no descifra")?;
    let title = match crate::groups_pb::GroupAttributeBlob::decode(&*blob).map_err(|_| "grupo: blob")?.content { Some(crate::groups_pb::group_attribute_blob::Content::Title(t)) => clean_title(&t), None => String::new() };
    Ok((title, g.version, members))
}

/// Timing of the three crypto steps on whatever machine runs it (the 3DS simulation logs it): (parse production params, receive, present, decrypt) in ms. Generated server params
/// are as expensive as production's (the cost does not depend on the key values).
#[cfg(feature = "sim-primary")]
pub fn bench() -> [u128; 4] {
    use std::time::Instant;
    let t = Instant::now();
    let prod = params_from_b64(PROD_PARAMS_B64).is_ok(); // first-use cost of the production params in the real build
    let p0 = t.elapsed().as_millis();
    assert!(prod);
    let secret = zkgroup::ServerSecretParams::generate([4; 32]);
    let public = secret.get_public_params();
    let (aci, pni, day) = ("aaaaaaaa-1111-4222-8333-444444444444", "bbbbbbbb-1111-4222-8333-555555555555", day_of(1_800_000_000));
    let id = |s: &str| uuid::Uuid::parse_str(s).unwrap();
    let resp = zkgroup::auth::AuthCredentialWithPniZkcResponse::issue_credential(id(aci).into(), id(pni).into(), Timestamp::from_epoch_seconds(day), &secret, [1; 32]);
    let t = Instant::now();
    let cred = receive(&public, aci, pni, day, &zkgroup::serialize(&resp)).unwrap();
    let a = t.elapsed().as_millis();
    let t = Instant::now();
    let auth = authorization(&public, &cred, &[0x21; 32], [2; 32]).unwrap();
    let b = t.elapsed().as_millis();
    let gp = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([0x21; 32]));
    let blob = { use prost::Message as _; crate::groups_pb::GroupAttributeBlob { content: Some(crate::groups_pb::group_attribute_blob::Content::Title("bench".into())) }.encode_to_vec() };
    let body = { use prost::Message as _; crate::groups_pb::GroupResponse { group: Some(crate::groups_pb::Group { title: gp.encrypt_blob_with_padding([3; 32], &blob, 0), ..Default::default() }) }.encode_to_vec() };
    let t = Instant::now();
    let ok = parse_group(&body, &[0x21; 32]).is_ok() && auth.len() > 10;
    let c = t.elapsed().as_millis();
    assert!(ok);
    [p0, a, b, c]
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Rec { pub mk: [u8; 32], pub seen: u32, pub got: u32, pub state: u8, pub title: String }
impl Rec {
    fn enc(&self) -> Vec<u8> { let mut v = self.mk.to_vec(); v.extend(self.seen.to_be_bytes()); v.extend(self.got.to_be_bytes()); v.push(self.state); v.extend(self.title.as_bytes()); v }
    fn dec(b: &[u8]) -> Option<Rec> {
        Some(Rec { mk: b.get(..32)?.try_into().ok()?, seen: u32::from_be_bytes(b.get(32..36)?.try_into().ok()?), got: u32::from_be_bytes(b.get(36..40)?.try_into().ok()?), state: *b.get(40)?, title: String::from_utf8_lossy(b.get(41..)?).into_owned() })
    }
    /// Worth a fetch: never fetched, or a message announced a newer revision than the cached title.
    pub fn wants_fetch(&self) -> bool { self.state == 0 || self.seen > self.got }
}
fn rec_path(id: &[u8; 32]) -> String { format!("gt/{}", hex(id)) }
pub fn thread_of(path: &str) -> String { format!("g-{}", path.strip_prefix("gt/").unwrap_or(path)) }
pub fn load<S: Storage>(st: &Shared<S>, thread: &str) -> Option<Rec> {
    Rec::dec(&get(st, &format!("gt/{}", thread.strip_prefix("g-")?)).ok()??)
}
pub fn save<S: Storage>(st: &Shared<S>, thread: &str, r: &Rec) -> std::io::Result<()> {
    put(st, &format!("gt/{}", thread.strip_prefix("g-").unwrap_or(thread)), &r.enc())
}
/// Remember the master key of a group seen in a message (the record is created once) and the highest revision announced.
/// A write only when something changed; best effort for the caller (the message is already stored).
pub fn note<S: Storage>(st: &Shared<S>, mk: &[u8], rev: u32) -> std::io::Result<()> {
    let Some(id) = crate::group::group_id(mk) else { return Ok(()) };
    let Ok(key) = <[u8; 32]>::try_from(mk) else { return Ok(()) };
    match get(st, &rec_path(&id))?.and_then(|b| Rec::dec(&b)) {
        Some(r) if r.mk != key || rev <= r.seen => Ok(()),
        Some(r) => put(st, &rec_path(&id), &Rec { seen: rev, ..r }.enc()),
        None => put(st, &rec_path(&id), &Rec { mk: key, seen: rev, ..Default::default() }.enc()),
    }
}
/// Member list of a group, next to its record: `gm/<hex id>` = revision (u32 BE) | too-big flag | 16-byte ACIs. (revision, too big, ACIs).
pub fn load_members<S: Storage>(st: &Shared<S>, thread: &str) -> Option<(u32, bool, Vec<String>)> {
    let b = get(st, &format!("gm/{}", thread.strip_prefix("g-")?)).ok()??;
    let ids = b.get(5..)?.chunks_exact(16).map(|c| uuid::Uuid::from_slice(c).map(|u| u.to_string())).collect::<Result<Vec<_>, _>>().ok()?;
    Some((u32::from_be_bytes(b.get(..4)?.try_into().ok()?), *b.get(4)? == 1, ids))
}
pub fn save_members<S: Storage>(st: &Shared<S>, thread: &str, rev: u32, m: Option<&[String]>) -> std::io::Result<()> {
    let mut v = rev.to_be_bytes().to_vec();
    v.push(u8::from(m.is_none()));
    for a in m.unwrap_or_default() { if let Ok(u) = uuid::Uuid::parse_str(a) { v.extend(u.as_bytes()); } }
    put(st, &format!("gm/{}", thread.strip_prefix("g-").unwrap_or(thread)), &v)
}
/// Every stored group: (thread key, record).
pub fn all<S: Storage>(st: &Shared<S>) -> Vec<(String, Rec)> {
    let names = st.borrow().list("gt").unwrap_or_default();
    names.into_iter().filter(|n| !n.ends_with(".tmp")).filter_map(|n| { let t = thread_of(&n); load(st, &t).map(|r| (t, r)) }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zkgroup::{auth::AuthCredentialWithPniZkcResponse, ServerSecretParams};

    #[test]
    fn production_params_parse() { params_from_b64(PROD_PARAMS_B64).expect("production ServerPublicParams must deserialize"); assert!(params_from_b64("AAAA").is_err()); }

    #[test]
    fn titles_are_cleaned() {
        assert_eq!(clean_title("  Fam\u{202E}ilia\u{0007} \u{200B}2025\n"), "Familia 2025");
        assert_eq!(clean_title(&"x".repeat(200)).chars().count(), MAX_TITLE_CHARS);
        assert_eq!(clean_title("\u{202E}\u{2066}"), "");
    }

    #[test]
    fn credential_json_picks_the_day_and_tolerates_a_pni_tag() {
        let (b, pni) = parse_credentials(br#"{"pni":"PNI:11111111-2222-3333-4444-555555555555","credentials":[{"credential":"AQID","redemptionTime":86400},{"credential":"BAUG","redemptionTime":172800}]}"#, 172_800).unwrap();
        assert_eq!((b, pni.as_deref()), (vec![4, 5, 6], Some("11111111-2222-3333-4444-555555555555")));
        assert!(parse_credentials(br#"{"credentials":[]}"#, 86400).is_err() && parse_credentials(b"x", 0).is_err());
        assert_eq!(cred_path(86400), "/v1/certificate/auth/group?redemptionStartSeconds=86400&redemptionEndSeconds=691200&v101=true&zkcCredential=true");
        assert!(cred_usable(DAY, DAY) && cred_usable(DAY, 3 * DAY - 1) && !cred_usable(DAY, 3 * DAY) && !cred_usable(DAY, DAY - 1));
    }

    #[test]
    fn credential_presentation_and_title_round_trip_against_a_generated_server() {
        let secret = ServerSecretParams::generate([9; 32]);
        let public = secret.get_public_params();
        let (aci, pni) = ("aaaaaaaa-1111-4222-8333-444444444444", "bbbbbbbb-1111-4222-8333-555555555555");
        let day = day_of(1_800_000_000);
        let resp = AuthCredentialWithPniZkcResponse::issue_credential(uuid::Uuid::parse_str(aci).unwrap().into(), uuid::Uuid::parse_str(pni).unwrap().into(), Timestamp::from_epoch_seconds(day), &secret, [3; 32]);
        let cred = receive(&public, aci, pni, day, &zkgroup::serialize(&resp)).unwrap();
        // a credential for another account does not verify
        assert!(receive(&public, "cccccccc-1111-4222-8333-444444444444", pni, day, &zkgroup::serialize(&resp)).is_err());
        let mk = [0x21u8; 32];
        let auth = authorization(&public, &cred, &mk, [5; 32]).unwrap();
        // what the server does: split the Basic header, verify the presentation for that group
        let raw = String::from_utf8(B64.decode(auth.strip_prefix("Basic ").unwrap()).unwrap()).unwrap();
        let (u, p) = raw.split_once(':').unwrap();
        let unhex = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<u8>>();
        let gpp: zkgroup::groups::GroupPublicParams = zkgroup::deserialize(&unhex(u)).unwrap();
        let pres = zkgroup::auth::AnyAuthCredentialPresentation::new(&unhex(p)).unwrap();
        secret.verify_auth_credential_presentation(gpp, &pres, Timestamp::from_epoch_seconds(day + 3600)).unwrap();
        assert!(secret.verify_auth_credential_presentation(gpp, &pres, Timestamp::from_epoch_seconds(day + 4 * DAY)).is_err());
        // the group: title blob made exactly like Android (encryptBlob = EncryptBlobWithPadding, padding 0)
        let gp = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(mk));
        use prost::Message as _;
        let blob = crate::groups_pb::GroupAttributeBlob { content: Some(crate::groups_pb::group_attribute_blob::Content::Title("Cena del viernes".into())) }.encode_to_vec();
        let g = crate::groups_pb::GroupResponse { group: Some(crate::groups_pb::Group { title: gp.encrypt_blob_with_padding([7; 32], &blob, 0), version: 4, ..Default::default() }) };
        assert_eq!(parse_group(&g.encode_to_vec(), &mk).unwrap(), ("Cena del viernes".to_string(), 4, Some(vec![])));
        assert!(parse_group(&g.encode_to_vec(), &[0x22; 32]).is_err(), "another group's key must not decrypt");
        // members: ciphertexts made like Android's (encrypt_service_id), a PNI member is dropped, > MAX_MEMBERS is "too big"
        let (m1, m2) = ("11111111-2222-4333-8444-555555555555", "66666666-2222-4333-8444-555555555555");
        let ct = |s: &str, pni: bool| { let u = uuid::Uuid::parse_str(s).unwrap(); let id: libsignal_core::ServiceId = if pni { libsignal_core::Pni::from(u).into() } else { libsignal_core::Aci::from(u).into() }; crate::groups_pb::Member { user_id: zkgroup::serialize(&gp.encrypt_service_id(id)) } };
        let mut g2 = g.clone();
        g2.group.as_mut().unwrap().members = vec![ct(m1, false), ct(m2, false), ct(m2, true), crate::groups_pb::Member { user_id: vec![1, 2] }];
        assert_eq!(parse_group(&g2.encode_to_vec(), &mk).unwrap().2, Some(vec![m1.to_string(), m2.to_string()]));
        g2.group.as_mut().unwrap().members = (0..=MAX_MEMBERS).map(|_| ct(m1, false)).collect();
        assert_eq!(parse_group(&g2.encode_to_vec(), &mk).unwrap().2, None);
        assert!(parse_group(b"\xff\xff", &mk).is_err());
        let r = request(&auth);
        assert!(String::from_utf8_lossy(&r).starts_with("GET /v2/groups/ HTTP/1.0\r\nHost: storage.signal.org\r\nAuthorization: Basic "));
    }

    #[test]
    fn records_round_trip_and_only_write_on_change() {
        use crate::{e2e::Tmp, store::Store};
        let t = Tmp::new("gtrec");
        let s = Store::create(t.fs(), libsignal_protocol::IdentityKeyPair::generate(&mut rand::rng()), 1).unwrap();
        let st = s.shared();
        let mk = [0x33u8; 32];
        note(&st, &mk, 2).unwrap();
        let th = crate::group::thread_key(&crate::group::group_id(&mk).unwrap());
        assert_eq!(load(&st, &th), Some(Rec { mk, seen: 2, got: 0, state: 0, title: String::new() }));
        let mut r = load(&st, &th).unwrap();
        r.state = 1; r.got = 2; r.title = "Hola".into();
        save(&st, &th, &r).unwrap();
        assert!(!load(&st, &th).unwrap().wants_fetch());
        note(&st, &mk, 2).unwrap(); // same revision: nothing changes
        note(&st, &mk, 1).unwrap(); // older: ignored
        assert_eq!(load(&st, &th).unwrap(), r);
        note(&st, &mk, 5).unwrap();
        assert!(load(&st, &th).unwrap().wants_fetch());
        assert_eq!(all(&st).len(), 1);
        assert_eq!(load_members(&st, &th), None);
        save_members(&st, &th, 3, Some(&["11111111-2222-4333-8444-555555555555".to_string()])).unwrap();
        assert_eq!(load_members(&st, &th), Some((3, false, vec!["11111111-2222-4333-8444-555555555555".to_string()])));
        save_members(&st, &th, 4, None).unwrap();
        assert_eq!(load_members(&st, &th), Some((4, true, vec![])));
        note(&st, &[1; 5], 1).unwrap(); // bad key: no record
        assert_eq!(all(&st).len(), 1);
    }
}
