//! Encryption at rest (Molly-style "passphrase lock"): a random 32-byte data key is wrapped under an Argon2id key derived from the
//! passphrase; every file goes through ChaCha20-Poly1305 with a random nonce and its logical path as AAD (no file swapping).
//!
//! `keys` header (plaintext file): "TSK1" | ver 1 | m_kib u32 | t u32 | salt[16] | nonce[12] | wrap(data key) [48]; the first 29 bytes
//! (magic..salt) are the AAD of the wrap, so weakening the KDF parameters fails authentication.
//! File: ver 1 | nonce[12] | ciphertext+tag. AAD = "tresigma/file/v1\0" + path (a trailing ".tmp" is stripped: `put` writes X.tmp then renames).
//!
//! NOT covered (documented limits): rollback of a file to an older valid version and deletion of files are not detected; file names
//! and sizes (contact ACIs under msg/ ses/ rid/) stay in clear; `settings` and `unlock_fails` are deliberately plain (see `PLAIN`).
use crate::store::Storage;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, ChaCha20Poly1305, Key, Nonce};
use rand::{rngs::OsRng, TryRngCore};
use std::{cell::RefCell, io, rc::Rc};
use zeroize::{Zeroize, Zeroizing};

pub type DataKey = Zeroizing<[u8; 32]>;
/// Shared holder of the unlocked data key. Every `EncStorage` clone of one session shares it, so locking = `lock()` once.
#[derive(Clone, Default)]
pub struct KeySlot(Rc<RefCell<Option<DataKey>>>, Rc<RefCell<ReadCache>>);

/// Decrypted file contents (and known-absent paths), shared by every `EncStorage` of the session. Without it each UI refresh decrypted and parsed
/// every conversation from the SD again (seconds on the ARM11). Cleared (zeroized) on lock; capped so it cannot eat the heap.
#[derive(Default)]
struct ReadCache {
    m: std::collections::HashMap<String, Zeroizing<Vec<u8>>>, none: std::collections::HashSet<String>, bytes: usize,
    /// Write-behind (`KeySlot::defer`): files accepted but not yet on the SD. Some = new content, None = to delete. `order` = flush order.
    defer: bool, dirty: std::collections::HashMap<String, Option<Zeroizing<Vec<u8>>>>, order: std::collections::VecDeque<String>, stage: std::collections::HashMap<String, Zeroizing<Vec<u8>>>,
    /// Durable in a journal segment (`wal/<n>`) but not yet in its own file: overlay for reads, applied by `checkpoint_step`.
    pending: std::collections::HashMap<String, Option<Zeroizing<Vec<u8>>>>, cp: std::collections::VecDeque<String>, segs: Vec<u64>, next_seq: u64,
    /// io stats: (count, total ms) of real SD operations: write+rename, remove, read miss.
    io: [(u32, u64); 3],
}
const CACHE_CAP: usize = 4 << 20; // diag: a list refresh took 1.7 s whenever the old 1 MiB cap overflowed and every thread was re-read from the SD
fn cacheable(p: &str) -> bool { !p.ends_with(".tmp") && !p.starts_with("thumb") }
impl ReadCache {
    fn drop_path(&mut self, p: &str) { self.none.remove(p); if let Some(v) = self.m.remove(p) { self.bytes -= v.len(); } }
    fn clear(&mut self) { self.m.clear(); self.none.clear(); self.bytes = 0; }
    fn mark(&mut self, p: &str, v: Option<Zeroizing<Vec<u8>>>) {
        match &v { Some(d) => { self.drop_path(p); self.put(p, d); } None => { self.drop_path(p); self.none.insert(p.into()); } }
        if self.dirty.insert(p.into(), v).is_none() && !self.order.iter().any(|x| x == p) { self.order.push_back(p.into()); }
    }
    fn put(&mut self, p: &str, d: &[u8]) {
        self.drop_path(p);
        if d.len() > CACHE_CAP / 4 { return; }
        if self.bytes + d.len() > CACHE_CAP { self.clear(); }
        self.bytes += d.len();
        self.m.insert(p.into(), Zeroizing::new(d.to_vec()));
    }
}
impl KeySlot {
    pub fn set(&self, k: DataKey) { self.1.borrow_mut().clear(); *self.0.borrow_mut() = Some(k); }
    /// Zeroizes the key (Zeroizing drops it) and the cached plaintext.
    pub fn lock(&self) { *self.0.borrow_mut() = None; let mut c = self.1.borrow_mut(); c.clear(); c.dirty.clear(); c.order.clear(); c.stage.clear(); c.pending.clear(); c.cp.clear(); c.segs.clear(); }
    /// Write-behind mode. A write lands in memory; `flush_step` makes everything pending durable with ONE new file (a journal segment `wal/<n>`:
    /// the SD costs ~0.1 s per file operation on the 3DS and a received message touches three files); `checkpoint_step` later applies the
    /// journal to the real files, one file per call, coalescing repeated updates. `EncStorage::recover` replays segments after a restart.
    pub fn defer(&self, on: bool) { self.1.borrow_mut().defer = on; }
    /// (SD ops count, ms) since the last call: [write, remove, read-miss].
    pub fn take_io(&self) -> [(u32, u64); 3] { std::mem::take(&mut self.1.borrow_mut().io) }
    pub fn is_open(&self) -> bool { self.0.borrow().is_some() }
}

/// Files that stay unencrypted on purpose: the KDF header, the hand-edited settings file, the failed-attempt counter.
/// Anyone with SD write access can change them (settings: e.g. disable auto-lock; counter: reset the backoff).
pub const PLAIN: &[&str] = &["keys", "settings", "unlock_fails"];
/// Layout of the store (store.rs): used to enumerate files for migration.
const FILES: &[&str] = &["account.json", "identity", "meta"];
const DIRS: &[&str] = &["pk", "spk", "kpk", "klr", "klr_used", "ses", "rid", "msg"];
const MIG: &str = "mig";
const HDR_LEN: usize = 4 + 1 + 8 + 16 + 12 + 48;
const AAD_LEN: usize = 29;
pub const MIN_PASS: usize = 8;
pub const MAX_PASS: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams { pub m_kib: u32, pub t: u32 }
impl KdfParams {
    /// Chosen from a measurement in Azahar (docs/encrypted-storage.md): about 1 s of guest time on an Old 3DS model.
    pub const DEFAULT: KdfParams = KdfParams { m_kib: 4096, t: 3 };
    /// Host tests only.
    pub const FAST: KdfParams = KdfParams { m_kib: 64, t: 1 };
}

#[derive(Debug, PartialEq, Eq)]
pub enum CryptError {
    WrongPassphrase,
    /// Header or file failed authentication / has a bad format: tampered, foreign, or truncated.
    Corrupt,
    Locked,
    Io(String),
}
impl std::fmt::Display for CryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for CryptError {}
impl From<io::Error> for CryptError { fn from(e: io::Error) -> Self { CryptError::Io(e.to_string()) } }
impl From<CryptError> for crate::Error { fn from(e: CryptError) -> Self { crate::Error::Io(e.to_string()) } }

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.try_fill_bytes(&mut b).expect("rng"); // fail closed, like the rest of the app
    b
}

/// Argon2id(passphrase, salt) -> 32-byte wrapping key. The 1 KiB blocks are wiped afterwards.
pub fn derive(pass: &[u8], salt: &[u8], p: KdfParams) -> Result<Zeroizing<[u8; 32]>, CryptError> {
    if !(8..=16384).contains(&p.m_kib) || !(1..=16).contains(&p.t) { return Err(CryptError::Corrupt); }
    let params = Params::new(p.m_kib, p.t, 1, Some(32)).map_err(|_| CryptError::Corrupt)?;
    let mut mem = vec![Block::default(); params.block_count()];
    let mut out = Zeroizing::new([0u8; 32]);
    let r = Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into_with_memory(pass, salt, &mut *out, &mut mem[..]);
    mem.iter_mut().for_each(|b| b.zeroize());
    r.map_err(|_| CryptError::Corrupt)?;
    Ok(out)
}

fn header(pass: &str, key: &DataKey, p: KdfParams) -> Result<Vec<u8>, CryptError> {
    let mut h = Vec::with_capacity(HDR_LEN);
    h.extend_from_slice(b"TSK1\x01");
    h.extend_from_slice(&p.m_kib.to_be_bytes());
    h.extend_from_slice(&p.t.to_be_bytes());
    h.extend_from_slice(&rand_bytes::<16>());
    let nonce = rand_bytes::<12>();
    let kek = derive(pass.as_bytes(), &h[13..29], p)?;
    let ct = ChaCha20Poly1305::new(Key::from_slice(&*kek)).encrypt(Nonce::from_slice(&nonce), Payload { msg: &**key, aad: &h[..AAD_LEN] }).map_err(|_| CryptError::Corrupt)?;
    h.extend_from_slice(&nonce);
    h.extend_from_slice(&ct);
    Ok(h)
}

/// Unwrap the data key from a `keys` header. WrongPassphrase also covers a tampered header (indistinguishable by design).
pub fn open_header(h: &[u8], pass: &str) -> Result<DataKey, CryptError> {
    if h.len() != HDR_LEN || &h[..5] != b"TSK1\x01" { return Err(CryptError::Corrupt); }
    let p = KdfParams { m_kib: u32::from_be_bytes(h[5..9].try_into().unwrap()), t: u32::from_be_bytes(h[9..13].try_into().unwrap()) };
    let kek = derive(pass.as_bytes(), &h[13..29], p)?;
    let pt = ChaCha20Poly1305::new(Key::from_slice(&*kek)).decrypt(Nonce::from_slice(&h[29..41]), Payload { msg: &h[41..], aad: &h[..AAD_LEN] }).map_err(|_| CryptError::WrongPassphrase)?;
    let pt = Zeroizing::new(pt);
    let mut k = Zeroizing::new([0u8; 32]);
    if pt.len() != 32 { return Err(CryptError::Corrupt); }
    k.copy_from_slice(&pt);
    Ok(k)
}

fn put_plain<S: Storage>(s: &mut S, p: &str, d: &[u8]) -> io::Result<()> {
    let t = format!("{p}.tmp");
    s.write(&t, d)?;
    s.rename(&t, p)
}

pub fn has_keys<S: Storage>(s: &S) -> io::Result<bool> { Ok(s.read("keys")?.is_some()) }
/// Pre-encryption data (no `keys` file but an account or identity file): offer to encrypt it in place.
pub fn has_legacy<S: Storage>(s: &S) -> io::Result<bool> {
    Ok(s.read("keys")?.is_none() && (s.read("account.json")?.is_some() || s.read("identity")?.is_some()))
}

/// Unlock an existing store: read `keys`, derive, unwrap. First completes an interrupted migration (needs no key).
pub fn unlock<S: Storage>(s: &mut S, pass: &str) -> Result<DataKey, CryptError> {
    finish_migration(s)?;
    open_header(&s.read("keys")?.ok_or(CryptError::Corrupt)?, pass)
}

/// First-run setup: new random data key wrapped under `pass`. If `migrate`, the legacy plaintext files are encrypted in place first.
/// Order: encrypt + verify everything into `mig/`, write `keys` (commit point), then overwrite-and-replace the plaintext.
pub fn setup<S: Storage>(s: &mut S, pass: &str, p: KdfParams, migrate: bool) -> Result<DataKey, CryptError> {
    if !(MIN_PASS..=MAX_PASS).contains(&pass.chars().count()) { return Err(CryptError::Corrupt); }
    if s.read("keys")?.is_some() { return Err(CryptError::Corrupt); } // never replace an existing header (would orphan the data)
    let key: DataKey = Zeroizing::new(rand_bytes::<32>());
    let hdr = header(pass, &key, p)?;
    wipe_mig(s)?;
    if migrate { stage_migration(s, &key)?; }
    put_plain(s, "keys", &hdr)?;
    finish_migration(s)?;
    Ok(key)
}

/// Change the passphrase: only the wrap is replaced (new salt, nonce and parameters); the data key and the files stay as they are.
pub fn change_passphrase<S: Storage>(s: &mut S, old: &str, new: &str, p: KdfParams) -> Result<(), CryptError> {
    if !(MIN_PASS..=MAX_PASS).contains(&new.chars().count()) { return Err(CryptError::Corrupt); }
    let key = open_header(&s.read("keys")?.ok_or(CryptError::Corrupt)?, old)?;
    Ok(put_plain(s, "keys", &header(new, &key, p)?)?)
}

fn canon(path: &str) -> &str { path.strip_suffix(".tmp").unwrap_or(path) }

pub fn seal(key: &DataKey, path: &str, data: &[u8]) -> Vec<u8> {
    let (nonce, aad) = (rand_bytes::<12>(), [b"tresigma/file/v1\0", canon(path).as_bytes()].concat());
    let ct = ChaCha20Poly1305::new(Key::from_slice(&**key)).encrypt(Nonce::from_slice(&nonce), Payload { msg: data, aad: &aad }).expect("encrypt");
    let mut out = Vec::with_capacity(13 + ct.len());
    out.push(1);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn open(key: &DataKey, path: &str, blob: &[u8]) -> Result<Vec<u8>, CryptError> {
    if blob.len() < 13 + 16 || blob[0] != 1 { return Err(CryptError::Corrupt); }
    let aad = [b"tresigma/file/v1\0", canon(path).as_bytes()].concat();
    ChaCha20Poly1305::new(Key::from_slice(&**key)).decrypt(Nonce::from_slice(&blob[1..13]), Payload { msg: &blob[13..], aad: &aad }).map_err(|_| CryptError::Corrupt)
}

/// `Storage` that encrypts everything except `PLAIN`. Integrity failure is an `InvalidData` error, never an empty/absent result.
pub struct EncStorage<S> { inner: S, key: KeySlot }
impl<S> EncStorage<S> {
    pub fn new(inner: S, key: KeySlot) -> Self { EncStorage { inner, key } }
    pub fn inner_mut(&mut self) -> &mut S { &mut self.inner }
    fn k(&self) -> io::Result<DataKey> {
        self.key.0.borrow().as_ref().map(|k| Zeroizing::new(**k)).ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "locked"))
    }
}
fn bad(e: CryptError) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, format!("integrity check failed ({e})")) }

/// Files that are never deferred: losing them to a crash would lose the account.
fn immediate(p: &str) -> bool { matches!(canon(p), "account.json" | "identity") }

impl<S: Storage> EncStorage<S> {
    /// Make everything accepted so far durable: one sealed journal segment. (A torn segment fails its tag at recovery: it was never acked.)
    fn journal(&mut self) -> io::Result<bool> {
        let k = self.k()?;
        let (plain, n, seq) = {
            let c = self.key.1.borrow();
            if c.order.is_empty() { return Ok(false); }
            let mut b = Zeroizing::new(Vec::new());
            for p in &c.order {
                let v = c.dirty.get(p).and_then(|v| v.as_ref());
                b.extend_from_slice(&(p.len() as u16).to_be_bytes());
                b.extend_from_slice(p.as_bytes());
                b.push(v.is_some() as u8);
                let d: &[u8] = v.map_or(&[], |v| v.as_slice());
                b.extend_from_slice(&(d.len() as u32).to_be_bytes());
                b.extend_from_slice(d);
            }
            (b, c.order.len(), c.next_seq.max(1))
        };
        let t0 = std::time::Instant::now();
        self.inner.write(&format!("wal/{seq}"), &seal(&k, &format!("wal/{seq}"), &plain))?;
        let mut c = self.key.1.borrow_mut();
        let order: Vec<String> = c.order.drain(..).collect();
        for p in order { let v = c.dirty.remove(&p).flatten(); if c.pending.insert(p.clone(), v).is_none() && !c.cp.iter().any(|x| *x == p) { c.cp.push_back(p); } }
        c.segs.push(seq);
        c.next_seq = seq + 1;
        c.io[0].0 += 1; c.io[0].1 += t0.elapsed().as_millis() as u64;
        let _ = n;
        Ok(true)
    }
    /// Apply one journaled file to its real place (messages first). When nothing is left, the segments are deleted.
    fn checkpoint_one(&mut self) -> io::Result<bool> {
        let k = self.k()?;
        let pick = {
            let c = self.key.1.borrow();
            c.cp.iter().find(|p| p.starts_with("msg/")).or(c.cp.front()).cloned()
        };
        let Some(p) = pick else { return Ok(false) };
        let v = self.key.1.borrow().pending.get(&p).cloned().flatten();
        let t0 = std::time::Instant::now();
        match &v {
            Some(d) => { let t = format!("{p}.tmp"); self.inner.write(&t, &seal(&k, &p, d))?; self.inner.rename(&t, &p)?; }
            None => self.inner.remove(&p)?,
        }
        let done = {
            let mut c = self.key.1.borrow_mut();
            // still the same content? (a newer version may have been journaled meanwhile: then it stays pending)
            c.pending.remove(&p);
            c.cp.retain(|x| *x != p);
            c.io[1].0 += 1; c.io[1].1 += t0.elapsed().as_millis() as u64;
            c.cp.is_empty() && c.order.is_empty()
        };
        if done {
            let segs = std::mem::take(&mut self.key.1.borrow_mut().segs);
            for s in segs { self.inner.remove(&format!("wal/{s}"))?; }
        }
        Ok(true)
    }
    /// Durable now: lock, exit, tests. (The journal is replayed by `recover` at the next start.)
    pub fn flush_all(&mut self) -> io::Result<()> { self.journal()?; self.inner.settle(); Ok(()) }
    /// Everything into its real file (tests, migration-style callers).
    pub fn checkpoint_all(&mut self) -> io::Result<()> { self.journal()?; while self.checkpoint_one()? {} Ok(()) }
    /// After a restart: load the journal segments left by the last run into the read overlay (call right after the key is set, before the store opens).
    /// Returns how many segments failed their tag (a torn last write, or damage) and were dropped.
    pub fn recover(&mut self) -> io::Result<usize> {
        let k = self.k()?;
        let mut names: Vec<u64> = self.inner.list("wal")?.iter().filter_map(|n| n.parse().ok()).collect();
        names.sort();
        let mut bad = 0;
        for seq in names {
            let path = format!("wal/{seq}");
            let ok = self.inner.read(&path)?.and_then(|b| open(&k, &path, &b).ok()).map(Zeroizing::new);
            let Some(plain) = ok else { bad += 1; self.inner.remove(&path)?; continue };
            let (mut r, mut recs) = (&plain[..], vec![]);
            while r.len() >= 3 {
                let pl = u16::from_be_bytes([r[0], r[1]]) as usize;
                if r.len() < 2 + pl + 5 { break; }
                let p = String::from_utf8_lossy(&r[2..2 + pl]).into_owned();
                let (has, dl) = (r[2 + pl] == 1, u32::from_be_bytes(r[3 + pl..7 + pl].try_into().unwrap()) as usize);
                if r.len() < 7 + pl + dl { break; }
                recs.push((p, has.then(|| Zeroizing::new(r[7 + pl..7 + pl + dl].to_vec()))));
                r = &r[7 + pl + dl..];
            }
            let mut c = self.key.1.borrow_mut();
            for (p, v) in recs { c.drop_path(&p); if c.pending.insert(p.clone(), v).is_none() && !c.cp.iter().any(|x| *x == p) { c.cp.push_back(p); } }
            c.segs.push(seq);
            c.next_seq = c.next_seq.max(seq + 1);
        }
        Ok(bad)
    }
}

impl<S: Storage> Storage for EncStorage<S> {
    fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> {
        if PLAIN.contains(&canon(p)) { return self.inner.read(p); }
        let k = self.k()?;
        let c = cacheable(p);
        { let c = self.key.1.borrow(); if let Some(v) = c.dirty.get(p).or_else(|| c.pending.get(p)) { return Ok(v.as_ref().map(|d| d.to_vec())); } }
        if c {
            let cache = self.key.1.borrow();
            if let Some(v) = cache.m.get(p) { return Ok(Some(v.to_vec())); }
            if cache.none.contains(p) { return Ok(None); } // absent files (blocked, trust, timers...) were a SD lookup per thread per refresh
        }
        let t0 = std::time::Instant::now();
        let r = self.inner.read(p)?.map(|b| open(&k, p, &b).map_err(bad)).transpose()?;
        { let mut cc = self.key.1.borrow_mut(); cc.io[2].0 += 1; cc.io[2].1 += t0.elapsed().as_millis() as u64; }
        if c { match &r { Some(d) => self.key.1.borrow_mut().put(p, d), None => { self.key.1.borrow_mut().none.insert(p.into()); } } }
        Ok(r)
    }
    fn write(&mut self, p: &str, d: &[u8]) -> io::Result<()> {
        if PLAIN.contains(&canon(p)) { return self.inner.write(p, d); }
        let k = self.k()?;
        if self.key.1.borrow().defer && !immediate(p) {
            let d = Zeroizing::new(d.to_vec());
            if p.ends_with(".tmp") { self.key.1.borrow_mut().stage.insert(canon(p).into(), d); } else { self.key.1.borrow_mut().mark(p, Some(d)); }
            return Ok(());
        }
        let b = seal(&k, p, d);
        self.key.1.borrow_mut().drop_path(p);
        self.inner.write(p, &b)
    }
    fn rename(&mut self, a: &str, b: &str) -> io::Result<()> {
        {
            let mut c = self.key.1.borrow_mut();
            if c.defer && !immediate(b) {
                if let Some(d) = c.stage.remove(canon(a)) { c.mark(b, Some(d)); return Ok(()); }
            }
            c.drop_path(b);
        }
        self.inner.rename(a, b)
    }
    fn remove(&mut self, p: &str) -> io::Result<()> {
        let mut c = self.key.1.borrow_mut();
        if c.defer && !immediate(p) { c.stage.remove(canon(p)); c.mark(p, None); return Ok(()); }
        c.drop_path(p);
        drop(c);
        self.inner.remove(p)
    }
    fn list(&self, d: &str) -> io::Result<Vec<String>> {
        let mut v = self.inner.list(d)?;
        let c = self.key.1.borrow();
        let pre = format!("{d}/");
        for (p, e) in c.pending.iter().filter(|(p, _)| !c.dirty.contains_key(*p)).chain(c.dirty.iter()) {
            let Some(n) = p.strip_prefix(&pre).filter(|n| !n.contains('/')) else { continue };
            match e { Some(_) => if !v.iter().any(|x| x == n) { v.push(n.into()); }, None => v.retain(|x| x != n) }
        }
        Ok(v)
    }
    fn flush_step(&mut self, _budget_ms: u64) -> io::Result<usize> { self.journal()?; Ok(self.dirty()) }
    fn checkpoint_step(&mut self, budget_ms: u64, force: bool) -> io::Result<usize> {
        let (segs, t0) = (self.key.1.borrow().segs.len(), std::time::Instant::now());
        // spread over idle ticks unless the journal is getting long
        if segs == 0 { return Ok(0); }
        let _ = force;
        while self.checkpoint_one()? { if t0.elapsed().as_millis() as u64 >= budget_ms { break; } }
        Ok(self.key.1.borrow().cp.len())
    }
    fn journal_len(&self) -> usize { self.key.1.borrow().segs.len() }
    fn dirty(&self) -> usize { self.key.1.borrow().order.len() }
    fn busy(&self) -> usize { self.inner.busy() }
    fn settle(&mut self) { self.inner.settle() }
    fn io_stats(&mut self) -> String { let t = self.key.take_io(); format!("io seg={}/{}ms ckpt={}/{}ms rd={}/{}ms", t[0].0, t[0].1, t[1].0, t[1].1, t[2].0, t[2].1) }
}

// ---- migration ----------------------------------------------------------------------------------

fn all_paths<S: Storage>(s: &S, root: &str) -> io::Result<Vec<String>> {
    let j = |a: &str, b: &str| if a.is_empty() { b.to_string() } else { format!("{a}/{b}") };
    let mut v: Vec<String> = FILES.iter().filter(|f| s.read(&j(root, f)).ok().flatten().is_some()).map(|f| f.to_string()).collect();
    for d in DIRS { for n in s.list(&j(root, d))? { v.push(format!("{d}/{n}")); } }
    Ok(v)
}

fn wipe_mig<S: Storage>(s: &mut S) -> io::Result<()> {
    for p in all_paths(s, MIG)? { s.remove(&format!("{MIG}/{p}"))?; }
    Ok(())
}

/// Encrypt every plaintext file into `mig/<path>` and read each one back to check it decrypts to the same bytes.
fn stage_migration<S: Storage>(s: &mut S, key: &DataKey) -> Result<(), CryptError> {
    for p in all_paths(s, "")? {
        let Some(plain) = s.read(&p)? else { continue };
        let plain = Zeroizing::new(plain);
        let m = format!("{MIG}/{p}");
        s.write(&m, &seal(key, &p, &plain))?;
        let back = open(key, &p, &s.read(&m)?.ok_or(CryptError::Corrupt)?)?;
        if back != *plain { return Err(CryptError::Corrupt); }
    }
    Ok(())
}

/// Replace each plaintext file by its verified encrypted copy: overwrite the old bytes with zeros first (best effort: FAT and SD
/// wear levelling give no guarantee the old clusters are really overwritten), then rename over it. Idempotent: resumes after a crash.
pub fn finish_migration<S: Storage>(s: &mut S) -> io::Result<()> {
    if s.read("keys")?.is_none() { return Ok(()); } // not committed: `mig/` is scratch and gets wiped by the next setup
    for p in all_paths(s, MIG)? {
        let m = format!("{MIG}/{p}");
        if let Some(old) = s.read(&p)? { s.write(&p, &vec![0u8; old.len()])?; }
        s.rename(&m, &p)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    pub struct MemStorage(pub HashMap<String, Vec<u8>>);
    impl Storage for MemStorage {
        fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> { Ok(self.0.get(p).cloned()) }
        fn write(&mut self, p: &str, d: &[u8]) -> io::Result<()> { self.0.insert(p.into(), d.to_vec()); Ok(()) }
        fn rename(&mut self, from: &str, to: &str) -> io::Result<()> { let d = self.0.remove(from).ok_or(io::ErrorKind::NotFound)?; self.0.insert(to.into(), d); Ok(()) }
        fn remove(&mut self, p: &str) -> io::Result<()> { self.0.remove(p); Ok(()) }
        fn list(&self, dir: &str) -> io::Result<Vec<String>> {
            let pre = format!("{dir}/");
            Ok(self.0.keys().filter_map(|k| k.strip_prefix(&pre)).filter(|r| !r.contains('/') && !r.ends_with(".tmp")).map(String::from).collect())
        }
    }

    const P: KdfParams = KdfParams::FAST;
    fn enc(m: MemStorage, k: &KeySlot) -> EncStorage<MemStorage> { EncStorage::new(m, k.clone()) }

    #[test]
    fn wrap_unwrap_and_wrong_passphrase() {
        let mut m = MemStorage(HashMap::new());
        let k = setup(&mut m, "correct horse", P, false).unwrap();
        assert_eq!(*unlock(&mut m, "correct horse").unwrap(), *k);
        assert_eq!(unlock(&mut m, "correct horsE").unwrap_err(), CryptError::WrongPassphrase);
        assert_eq!(setup(&mut m, "another one!", P, false).unwrap_err(), CryptError::Corrupt, "no second header");
        assert_eq!(setup(&mut MemStorage(HashMap::new()), "short", P, false).unwrap_err(), CryptError::Corrupt, "min length");
    }

    #[test]
    fn header_tamper_is_rejected() {
        let mut m = MemStorage(HashMap::new());
        setup(&mut m, "correct horse", P, false).unwrap();
        for i in [5usize, 9, 13, 30, 60, 88] { // params, salt, nonce, wrapped key
            let mut h = m.read("keys").unwrap().unwrap();
            h[i] ^= 1;
            let mut t = MemStorage(m.0.clone());
            t.write("keys", &h).unwrap();
            assert!(unlock(&mut t, "correct horse").is_err(), "byte {i}");
        }
        let mut t = MemStorage(m.0.clone());
        t.write("keys", &[0; 10]).unwrap();
        assert_eq!(unlock(&mut t, "correct horse").unwrap_err(), CryptError::Corrupt);
    }

    #[test]
    fn files_roundtrip_tamper_and_swap() {
        let slot = KeySlot::default();
        let mut m = MemStorage(HashMap::new());
        slot.set(setup(&mut m, "correct horse", P, false).unwrap());
        let mut e = enc(m, &slot);
        e.write("ses/a.1", b"session A").unwrap();
        e.write("ses/b.1", b"session B").unwrap();
        e.write("settings", b"lock.idle_minutes=5").unwrap();
        assert_eq!(e.read("ses/a.1").unwrap().unwrap(), b"session A");
        assert_eq!(e.read("nope").unwrap(), None);
        assert!(!String::from_utf8_lossy(&e.inner.0["ses/a.1"]).contains("session"), "ciphertext only");
        assert_eq!(e.inner.0["settings"], b"lock.idle_minutes=5", "settings stay plain");
        // swap two valid files: AAD mismatch
        let (a, b) = (e.inner.0["ses/a.1"].clone(), e.inner.0["ses/b.1"].clone());
        e.inner.0.insert("ses/a.1".into(), b);
        e.inner.0.insert("ses/b.1".into(), a.clone());
        e.key.1.borrow_mut().clear(); // the test edits the files behind the cache
        assert_eq!(e.read("ses/a.1").unwrap_err().kind(), io::ErrorKind::InvalidData);
        // bit flip, truncation, plaintext planted
        let mut f = a.clone(); f[20] ^= 1;
        e.inner.0.insert("ses/b.1".into(), f);
        e.key.1.borrow_mut().clear(); // the test edits the files behind the cache
        assert!(e.read("ses/b.1").is_err());
        e.inner.0.insert("ses/b.1".into(), a[..a.len() - 1].to_vec());
        e.key.1.borrow_mut().clear(); // the test edits the files behind the cache
        assert!(e.read("ses/b.1").is_err());
        e.inner.0.insert("rid/x.1".into(), b"planted identity".to_vec());
        e.key.1.borrow_mut().clear(); // the test edits the files behind the cache
        assert!(e.read("rid/x.1").is_err());
        // locked: nothing readable or writable
        slot.lock();
        e.key.1.borrow_mut().clear(); // the test edits the files behind the cache
        assert_eq!(e.read("ses/a.1").unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(e.write("ses/c.1", b"x").is_err());
    }

    #[test]
    fn tmp_then_rename_keeps_logical_path_aad() {
        let slot = KeySlot::default();
        let mut m = MemStorage(HashMap::new());
        slot.set(setup(&mut m, "correct horse", P, false).unwrap());
        let mut e = enc(m, &slot);
        e.write("msg/t.tmp", b"hello").unwrap();
        e.rename("msg/t.tmp", "msg/t").unwrap();
        assert_eq!(e.read("msg/t").unwrap().unwrap(), b"hello");
    }

    #[test]
    fn rotation_rewraps_only_the_header() {
        let slot = KeySlot::default();
        let mut m = MemStorage(HashMap::new());
        slot.set(setup(&mut m, "old passphrase", P, false).unwrap());
        let mut e = enc(m, &slot);
        e.write("identity", b"secret").unwrap();
        let (before, files) = (e.inner.0["keys"].clone(), e.inner.0["identity"].clone());
        change_passphrase(&mut e.inner, "old passphrase", "new passphrase", KdfParams { m_kib: 128, t: 2 }).unwrap();
        assert_ne!(before, e.inner.0["keys"]);
        assert_eq!(files, e.inner.0["identity"], "files untouched");
        assert_eq!(unlock(&mut e.inner, "old passphrase").unwrap_err(), CryptError::WrongPassphrase);
        let k = unlock(&mut e.inner, "new passphrase").unwrap();
        assert_eq!(*k, **slot.0.borrow().as_ref().unwrap());
        assert_eq!(change_passphrase(&mut e.inner, "bad passphrase", "other one 123", P).unwrap_err(), CryptError::WrongPassphrase);
    }

    #[test]
    fn read_cache_follows_writes_and_dies_with_the_lock() {
        let slot = KeySlot::default();
        slot.set(Zeroizing::new([3u8; 32]));
        let mut e = enc(MemStorage(HashMap::new()), &slot);
        for v in [&b"one"[..], b"two"] { e.write("msg/t.tmp", v).unwrap(); e.rename("msg/t.tmp", "msg/t").unwrap(); assert_eq!(e.read("msg/t").unwrap().unwrap(), v); assert_eq!(e.read("msg/t").unwrap().unwrap(), v); }
        assert_eq!(slot.1.borrow().m.len(), 1);
        e.remove("msg/t").unwrap();
        assert_eq!(e.read("msg/t").unwrap(), None);
        e.write("msg/u", b"x").unwrap(); // direct write: the cached copy must not survive it
        assert_eq!(e.read("msg/u").unwrap().unwrap(), b"x");
        e.write("msg/u", b"y").unwrap();
        assert_eq!(e.read("msg/u").unwrap().unwrap(), b"y");
        slot.lock();
        assert!(slot.1.borrow().m.is_empty());
        assert!(e.read("msg/u").is_err(), "locked: no plaintext from the cache");
    }

    #[test]
    fn write_behind_journals_one_file_serves_reads_and_survives_a_restart() {
        let slot = KeySlot::default();
        slot.set(Zeroizing::new([5u8; 32]));
        slot.defer(true);
        let mut e = enc(MemStorage(HashMap::new()), &slot);
        for (p, d) in [("msg/a", &b"one"[..]), ("ses/b.1", b"two"), ("msg/a", b"three")] { e.write(&format!("{p}.tmp"), d).unwrap(); e.rename(&format!("{p}.tmp"), p).unwrap(); }
        e.write("account.json", b"acct").unwrap(); // never deferred
        assert!(e.inner.0.keys().all(|k| k == "account.json"), "nothing but the account on the medium yet: {:?}", e.inner.0.keys().collect::<Vec<_>>());
        assert_eq!((e.dirty(), e.read("msg/a").unwrap().unwrap(), e.read("ses/b.1").unwrap().unwrap()), (2, b"three".to_vec(), b"two".to_vec()), "same file twice = one pending");
        assert_eq!(e.list("msg").unwrap(), vec!["a".to_string()]);
        assert_eq!(e.flush_step(0).unwrap(), 0);
        assert_eq!(e.inner.0.keys().filter(|k| k.starts_with("wal/")).count(), 1, "three files, ONE journal segment");
        assert!(!e.inner.0.contains_key("msg/a"), "not applied yet");
        assert_eq!(e.read("msg/a").unwrap().unwrap(), b"three", "served from the journal overlay");
        // crash here: a fresh engine on the same medium recovers it
        let mem = MemStorage(e.inner.0.clone());
        let (slot2, mut e2) = { let s2 = KeySlot::default(); s2.set(Zeroizing::new([5u8; 32])); let e2 = enc(mem, &s2); (s2, e2) };
        assert_eq!(e2.read("msg/a").unwrap(), None, "before recovery nothing is visible");
        assert_eq!(e2.recover().unwrap(), 0);
        assert_eq!((e2.read("msg/a").unwrap().unwrap(), e2.read("ses/b.1").unwrap().unwrap(), e2.list("ses").unwrap()), (b"three".to_vec(), b"two".to_vec(), vec!["b.1".to_string()]));
        e2.checkpoint_all().unwrap();
        assert!(e2.inner.0.contains_key("msg/a") && !e2.inner.0.keys().any(|k| k.starts_with("wal/") || k.ends_with(".tmp")), "applied and the journal is gone");
        assert!(!String::from_utf8_lossy(&e2.inner.0["msg/a"]).contains("three"), "sealed on the medium");
        // delete is journaled too
        e2.remove("ses/b.1").unwrap();
        assert_eq!(e2.read("ses/b.1").unwrap(), None);
        e2.checkpoint_all().unwrap();
        assert!(!e2.inner.0.contains_key("ses/b.1"));
        // a torn segment is dropped, not trusted
        e2.inner.0.insert("wal/9".into(), vec![1, 2, 3, 4]);
        assert_eq!(e2.recover().unwrap(), 1);
        assert!(!e2.inner.0.contains_key("wal/9"));
        slot.defer(false); slot2.defer(false);
        e2.write("ses/c.1", b"x").unwrap();
        assert!(e2.inner.0.contains_key("ses/c.1"), "write-through again once deferral is off");
    }

    fn legacy() -> MemStorage {
        let mut m = MemStorage(HashMap::new());
        for (p, d) in [("account.json", "{\"password\":\"hunter2\"}"), ("identity", "idkey"), ("meta", "m"), ("ses/a.1", "sess"), ("msg/t1", "hi"), ("settings", "x=1")] {
            m.write(p, d.as_bytes()).unwrap();
        }
        m
    }

    #[test]
    fn migration_encrypts_everything_and_leaves_no_plaintext() {
        let mut m = legacy();
        assert!(has_legacy(&m).unwrap());
        let slot = KeySlot::default();
        slot.set(setup(&mut m, "correct horse", P, true).unwrap());
        assert!(!has_legacy(&m).unwrap());
        assert!(!m.0.keys().any(|k| k.starts_with("mig/")), "scratch copies renamed away");
        let e = enc(m, &slot);
        assert_eq!(e.read("account.json").unwrap().unwrap(), b"{\"password\":\"hunter2\"}");
        assert_eq!(e.read("ses/a.1").unwrap().unwrap(), b"sess");
        assert_eq!(e.read("msg/t1").unwrap().unwrap(), b"hi");
        assert_eq!(e.inner.0["settings"], b"x=1");
        assert!(e.inner.0.iter().all(|(k, v)| PLAIN.contains(&k.as_str()) || !String::from_utf8_lossy(v).contains("hunter2")));
    }

    #[test]
    fn migration_resumes_after_crash_and_restarts_when_uncommitted() {
        // crash after the commit point (keys written) and after one file was already replaced
        let mut m = legacy();
        let key = setup(&mut m, "correct horse", P, true).unwrap();
        let mut c = legacy();
        stage_migration(&mut c, &key).unwrap();
        c.write("keys", &m.0["keys"]).unwrap();
        c.rename("mig/identity", "identity").unwrap();
        let k2 = unlock(&mut c, "correct horse").unwrap(); // completes the migration first
        assert_eq!(*k2, *key);
        let e = enc(c, &{ let s = KeySlot::default(); s.set(k2); s });
        assert_eq!(e.read("identity").unwrap().unwrap(), b"idkey");
        assert_eq!(e.read("account.json").unwrap().unwrap(), b"{\"password\":\"hunter2\"}");
        // crash before the commit: plaintext intact, scratch gets wiped by the next setup, no keys yet
        let mut u = legacy();
        stage_migration(&mut u, &key).unwrap();
        assert!(has_legacy(&u).unwrap());
        finish_migration(&mut u).unwrap(); // no keys: must not touch anything
        assert_eq!(u.0["identity"], b"idkey");
        let k3 = setup(&mut u, "correct horse", P, true).unwrap();
        let e = enc(u, &{ let s = KeySlot::default(); s.set(k3); s });
        assert_eq!(e.read("identity").unwrap().unwrap(), b"idkey");
    }

    #[test]
    fn filesystem_tmp_promotion_verifies() {
        // a real FsStorage: X missing, complete X.tmp present (crash between remove and rename) -> promoted and verified
        use crate::store::FsStorage;
        let dir = std::env::temp_dir().join(format!("tsig-crypt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let slot = KeySlot::default();
        let mut f = FsStorage(dir.clone());
        slot.set(setup(&mut f, "correct horse", P, false).unwrap());
        let mut e = EncStorage::new(f, slot);
        e.write("ses/a.1", b"data").unwrap();
        std::fs::rename(dir.join("ses/a.1"), dir.join("ses/a.1.tmp")).unwrap();
        assert_eq!(e.read("ses/a.1").unwrap().unwrap(), b"data");
        // partial tmp (power loss mid-write) -> error, not silently accepted
        std::fs::rename(dir.join("ses/a.1"), dir.join("ses/a.1.tmp")).unwrap();
        let t = std::fs::read(dir.join("ses/a.1.tmp")).unwrap();
        std::fs::write(dir.join("ses/a.1.tmp"), &t[..t.len() - 5]).unwrap();
        e.key.1.borrow_mut().clear(); // the test edits the files behind the cache
        assert!(e.read("ses/a.1").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
