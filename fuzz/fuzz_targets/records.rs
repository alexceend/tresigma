#![no_main]
use libfuzzer_sys::fuzz_target;

use libsignal_protocol::{IdentityKeyPair, ProtocolAddress, SenderKeyStore, DeviceId};
use rand::{rngs::StdRng, SeedableRng};
use std::{collections::HashMap, io};
use tresigma_core::{profile::ProfileDb, store::{MessageDb, Storage, Store}, thumbs::ThumbDb};
struct Mem(HashMap<String, Vec<u8>>);
impl Storage for Mem {
    fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> { Ok(self.0.get(p).cloned()) }
    fn write(&mut self, p: &str, d: &[u8]) -> io::Result<()> { self.0.insert(p.into(), d.to_vec()); Ok(()) }
    fn rename(&mut self, a: &str, b: &str) -> io::Result<()> { let d = self.0.remove(a).ok_or(io::ErrorKind::NotFound)?; self.0.insert(b.into(), d); Ok(()) }
    fn remove(&mut self, p: &str) -> io::Result<()> { self.0.remove(p); Ok(()) }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> { let pre = format!("{dir}/"); Ok(self.0.keys().filter_map(|k| k.strip_prefix(&pre)).filter(|r| !r.contains('/')).map(String::from).collect()) }
}
const ACI: &str = "11111111-1111-4111-8111-111111111111";
// Stored records as an attacker with the SD card (or a corrupted write) can present them: a panic here crash-loops at every start.
// First byte selects the record kind, the rest is the file content.
fuzz_target!(|d: &[u8]| {
    let Some((k, b)) = d.split_first() else { return };
    let mut rng = StdRng::seed_from_u64(1);
    let mut m = Mem(HashMap::new());
    let path = match k % 6 { 0 => "msg/t".to_string(), 1 => format!("trust/{ACI}"), 2 => format!("pc/{ACI}"), 3 => "thumb/00112233445566778899aabbccddeeff".to_string(), 4 => format!("sk/{ACI}.1.00000000000000000000000000000001"), _ => "settings".to_string() };
    m.0.insert(path, b.to_vec());
    let mut st = Store::create(m, IdentityKeyPair::generate(&mut rng), 1).unwrap();
    let sh = st.shared();
    match k % 6 {
        0 => { let mut db = MessageDb::new(sh); let _ = db.load("t"); let _ = db.load_all("t"); let _ = db.threads(); let _ = db.timer("t"); let _ = db.sweep("t", 1 << 40); let _ = db.start_expiry("t", None, 5); }
        1 => { let _ = st.identity.trust_state(ACI); let _ = st.identity.current_key(ACI); let _ = st.identity.approve(ACI); let _ = st.identity.set_verified(ACI, true); }
        2 => { let p = ProfileDb::new(sh); let _ = p.get(ACI); let _ = p.update(ACI, |c| c.tries = c.tries.wrapping_add(1)); }
        3 => { let t = ThumbDb::new(sh); let _ = t.get("00112233445566778899aabbccddeeff"); }
        4 => { let a = ProtocolAddress::new(ACI.to_string(), DeviceId::new(1).unwrap()); let u = uuid_1(); let _ = tresigma_core::store::block_on(st.sender.load_sender_key(&a, u)); }
        _ => { let _ = st.setting_bool("diag", false); let _ = st.cfg_opt("x"); let _ = st.is_blocked(ACI); }
    }
});
fn uuid_1() -> uuid::Uuid { uuid::Uuid::from_u128(1) }
