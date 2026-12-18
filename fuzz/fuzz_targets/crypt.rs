#![no_main]
use libfuzzer_sys::fuzz_target;

use std::{collections::HashMap, io};
use tresigma_core::{crypt::*, store::Storage};
struct Mem(HashMap<String, Vec<u8>>);
impl Storage for Mem {
    fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> { Ok(self.0.get(p).cloned()) }
    fn write(&mut self, p: &str, d: &[u8]) -> io::Result<()> { self.0.insert(p.into(), d.to_vec()); Ok(()) }
    fn rename(&mut self, a: &str, b: &str) -> io::Result<()> { let d = self.0.remove(a).ok_or(io::ErrorKind::NotFound)?; self.0.insert(b.into(), d); Ok(()) }
    fn remove(&mut self, p: &str) -> io::Result<()> { self.0.remove(p); Ok(()) }
    fn list(&self, _: &str) -> io::Result<Vec<String>> { Ok(vec![]) }
}
// Encrypted-storage file format and the passphrase header (an attacker with the SD card controls both).
fuzz_target!(|d: &[u8]| {
    let _ = open_header(d, "correct horse");
    let key = KeySlot::default();
    let mut m = Mem(HashMap::new());
    m.0.insert("msg/t".into(), d.to_vec());
    let mut s = EncStorage::new(m, key.clone());
    assert!(s.read("msg/t").is_err(), "locked");
    let mut hdr = Mem(HashMap::new());
    hdr.0.insert("keys".into(), d.to_vec());
    let _ = unlock(&mut hdr, "correct horse");
    let _ = has_legacy(&hdr);
    let _ = &mut s;
});
