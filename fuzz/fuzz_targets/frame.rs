#![no_main]
use libfuzzer_sys::fuzz_target;

use libsignal_protocol::IdentityKeyPair;
use rand::{rngs::StdRng, SeedableRng};
use std::{cell::RefCell, collections::HashMap, io};
use tresigma_core::{receive::{handle_frame, Ctx}, store::{MessageDb, Storage, Store}};

pub struct Mem(HashMap<String, Vec<u8>>);
impl Storage for Mem {
    fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> { Ok(self.0.get(p).cloned()) }
    fn write(&mut self, p: &str, d: &[u8]) -> io::Result<()> { self.0.insert(p.into(), d.to_vec()); Ok(()) }
    fn rename(&mut self, a: &str, b: &str) -> io::Result<()> { let d = self.0.remove(a).ok_or(io::ErrorKind::NotFound)?; self.0.insert(b.into(), d); Ok(()) }
    fn remove(&mut self, p: &str) -> io::Result<()> { self.0.remove(p); Ok(()) }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> { let pre = format!("{dir}/"); Ok(self.0.keys().filter_map(|k| k.strip_prefix(&pre)).filter(|r| !r.contains('/')).map(String::from).collect()) }
}
thread_local!(static ST: RefCell<Option<(Store<Mem>, MessageDb<Mem>, StdRng)>> = RefCell::new(None));

// Whole websocket frame -> WebSocketMessage -> Envelope -> (decrypt fails or, rarely, not) -> Content, on a fresh in-memory store.
fuzz_target!(|d: &[u8]| {
    ST.with(|s| {
        let mut s = s.borrow_mut();
        if s.is_none() {
            let mut rng = StdRng::seed_from_u64(7);
            let st = Store::create(Mem(HashMap::new()), IdentityKeyPair::generate(&mut rng), 1).unwrap();
            let db = MessageDb::new(st.shared());
            *s = Some((st, db, rng));
        }
        let (st, db, rng) = s.as_mut().unwrap();
        let roots = tresigma_core::receive::default_trust_roots();
        let ctx = Ctx { aci: "00000000-0000-4000-8000-000000000000", device_id: 2, trust_roots: &roots, now: std::time::SystemTime::now(), auto_decline: false, replay: false };
        let _ = handle_frame(st, db, &ctx, rng, d);
    });
});
