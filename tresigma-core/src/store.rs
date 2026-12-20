//! Persistent protocol store over a `Storage` medium (sdmc: on the 3DS, a tempdir in tests) plus a tiny message DB.
//! Nothing is cached: every trait call reads/writes one small file, so peak RAM is one session record, not the whole store.
//! Layout: `identity` | `meta` | `pk/<id>` | `spk/<id>` | `kpk/<id>` (one-time kyber) | `klr/<id>` (last resort) |
//! `klr_used/<id>` | `ses/<aci>.<dev>` | `rid/<aci>.<dev>` | `msg/<thread>`.
use crate::Error;
use async_trait::async_trait;
use libsignal_protocol::{
    error::Result as SResult, Direction, GenericSignedPreKey, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore,
    KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress, PublicKey,
    SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
};
use std::{cell::RefCell, future::Future, io, rc::Rc};

/// Reject session records bigger than this (libsignal allows up to 2000 skipped keys per chain, ~100+ KB each);
/// bounds RAM on a 64 MB device. shortcut: we refuse instead of pruning, since libsignal's caps are not configurable here.
pub const MAX_SESSION_BYTES: usize = 192 * 1024;
pub const MAX_THREAD_MESSAGES: usize = 200;
pub const MAX_GROUP_THREADS: usize = 100;
pub const CLOCK_SLACK_MS: u64 = 10 * 60 * 1000;
const MAX_BODY: usize = 8 * 1024;
const MAX_POINTER: usize = 2048;
const MAX_KYBER_BASE_KEYS: usize = 64;

pub trait Storage {
    fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>>;
    /// Plain (non-atomic) write; creates parent dirs. Callers go through `put` (tmp + rename).
    fn write(&mut self, path: &str, data: &[u8]) -> io::Result<()>;
    /// Replaces `to` if it exists.
    fn rename(&mut self, from: &str, to: &str) -> io::Result<()>;
    /// Missing file is not an error.
    fn remove(&mut self, path: &str) -> io::Result<()>;
    /// File names (not paths) directly in `dir`; missing dir = empty.
    fn list(&self, dir: &str) -> io::Result<Vec<String>>;
    /// Write-behind stores: persist pending files for about `budget_ms` (at least one file) and return how many are still pending.
    fn flush_step(&mut self, _budget_ms: u64) -> io::Result<usize> { Ok(0) }
    /// Files accepted but not yet on the medium.
    fn dirty(&self) -> usize { 0 }
    /// Operations handed to a background writer and not finished yet (0 for synchronous media).
    fn busy(&self) -> usize { 0 }
    /// Wait (bounded) until `busy()` is 0: lock and exit.
    fn settle(&mut self) {}
    /// Journal-style stores: apply the journal to the real files for about `budget_ms`; returns files still to apply.
    fn checkpoint_step(&mut self, _budget_ms: u64, _force: bool) -> io::Result<usize> { Ok(0) }
    /// Journal segments waiting to be applied.
    fn journal_len(&self) -> usize { 0 }
    /// Real medium operations since the last call, as a diag fragment (empty when not tracked).
    fn io_stats(&mut self) -> String { String::new() }
}

/// `std::fs` backed storage rooted at a directory (`sdmc:/3ds/tresigma/` on the console).
pub struct FsStorage(pub std::path::PathBuf);

impl Storage for FsStorage {
    fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> {
        let f = self.0.join(p);
        match std::fs::read(&f) {
            Ok(d) => Ok(Some(d)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // FAT can't rename over a file, so `rename` = remove + rename. A crash in between leaves only the complete .tmp.
                let t = self.0.join(format!("{p}.tmp"));
                match std::fs::rename(&t, &f).and_then(|_| std::fs::read(&f)) {
                    Ok(d) => Ok(Some(d)),
                    Err(_) => Ok(None),
                }
            }
            Err(e) => Err(e),
        }
    }
    fn write(&mut self, p: &str, d: &[u8]) -> io::Result<()> {
        let f = self.0.join(p);
        if let Some(dir) = f.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(f, d)
    }
    fn rename(&mut self, from: &str, to: &str) -> io::Result<()> {
        let _ = std::fs::remove_file(self.0.join(to));
        std::fs::rename(self.0.join(from), self.0.join(to))
    }
    fn remove(&mut self, p: &str) -> io::Result<()> {
        match std::fs::remove_file(self.0.join(p)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        match std::fs::read_dir(self.0.join(dir)) {
            Ok(rd) => Ok(rd.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| !n.ends_with(".tmp")).collect()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e),
        }
    }
}

pub type Shared<S> = Rc<RefCell<S>>;

/// Drive a future whose awaits are all immediately ready (every store call here is synchronous).
pub fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => unreachable!("store futures never suspend"),
    }
}

pub(crate) fn put<S: Storage>(s: &Shared<S>, p: &str, d: &[u8]) -> io::Result<()> {
    let (mut s, t) = (s.borrow_mut(), format!("{p}.tmp"));
    s.write(&t, d)?;
    s.rename(&t, p)
}
pub(crate) fn get<S: Storage>(s: &Shared<S>, p: &str) -> io::Result<Option<Vec<u8>>> {
    s.borrow().read(p)
}
#[derive(Debug)]
struct StorageError(String);
impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
}
impl std::error::Error for StorageError {}
pub(crate) fn ioe(e: io::Error) -> SignalProtocolError {
    SignalProtocolError::ApplicationCallbackError("storage", Box::new(StorageError(e.to_string())))
}
/// True when a libsignal error came from the storage medium (do not ack, retry later).
pub fn is_storage_error(e: &SignalProtocolError) -> bool {
    matches!(e, SignalProtocolError::ApplicationCallbackError("storage", _))
}
fn addr_file(a: &ProtocolAddress) -> SResult<String> {
    let n = a.name();
    if n.is_empty() || n.len() > 64 || !n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
        return Err(SignalProtocolError::InvalidArgument("address name".into()));
    }
    Ok(format!("{n}.{}", u32::from(a.device_id())))
}

pub struct IdentityFiles<S> { st: Shared<S>, pair: IdentityKeyPair, reg: u32, changed: std::cell::Cell<bool> }
pub struct SessionFiles<S>(Shared<S>);
pub struct PreKeyFiles<S>(Shared<S>);
pub struct SignedFiles<S>(Shared<S>);
pub struct KyberFiles<S>(Shared<S>);

#[async_trait(?Send)]
impl<S: Storage> IdentityKeyStore for IdentityFiles<S> {
    async fn get_identity_key_pair(&self) -> SResult<IdentityKeyPair> { Ok(self.pair) }
    async fn get_local_registration_id(&self) -> SResult<u32> { Ok(self.reg) }
    async fn save_identity(&mut self, a: &ProtocolAddress, id: &IdentityKey) -> SResult<IdentityChange> {
        let old = self.get_identity(a).await?;
        // trust first: a failing disk must surface before the ack, or the "changed" flag would be lost with the message
        if self.observe(a.name(), id).map_err(ioe)? { self.changed.set(true); }
        if old.as_ref() != Some(id) {
            put(&self.st, &format!("rid/{}", addr_file(a)?), &id.serialize()).map_err(ioe)?;
        }
        Ok(IdentityChange::from_changed(old.is_some_and(|o| o != *id)))
    }
    /// Signal-Android's rule (SignalBaseIdentityKeyStore): RECEIVING is always trusted (the message is authenticated by the new key
    /// and refusing it would only lose it; `save_identity` records the change and the UI warns). SENDING needs the key to be the one
    /// the user approved: a changed contact is blocked until `approve`.
    async fn is_trusted_identity(&self, a: &ProtocolAddress, id: &IdentityKey, d: Direction) -> SResult<bool> {
        if *id == *self.pair.identity_key() { return Ok(true); }
        if d == Direction::Receiving {
            // Called before libsignal touches any session state. When the key is new, prove now that the disk takes writes (nothing
            // is recorded yet: the message is not authenticated), so a failing SD fails the frame here, un-acked, with the ratchet untouched.
            let t = self.trust(a.name()).map_err(ioe)?;
            if t.approved.is_some_and(|k| k[..] != *id.serialize()) { put(&self.st, &format!("trust/{}.probe", a.name()), &[0]).map_err(ioe)?; }
            return Ok(true);
        }
        let t = self.trust(a.name()).map_err(ioe)?;
        Ok(t.pending.is_none() && t.approved.is_none_or(|k| k[..] == *id.serialize()))
    }
    async fn get_identity(&self, a: &ProtocolAddress) -> SResult<Option<IdentityKey>> {
        get(&self.st, &format!("rid/{}", addr_file(a)?)).map_err(ioe)?.map(|b| IdentityKey::decode(&b)).transpose()
    }
}

/// Per-ACI trust of a contact's identity key (file `trust/<aci>`: flags u8 (bit0 verified, bit1 pending key follows) | approved 33 B |
/// [pending 33 B]). No file = nothing seen yet; the approved key is then seeded from any `rid/<aci>.<dev>` the older versions wrote
/// (trust on first use is preserved, nothing is migrated on disk until the key changes).
#[derive(Clone, Default)]
struct Trust { approved: Option<[u8; 33]>, pending: Option<[u8; 33]>, verified: bool }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrustState {
    /// First use or approved by the user.
    Unverified,
    /// The user compared the safety number and confirmed it.
    Verified,
    /// A different key was seen and not approved yet: sending is blocked, the UI warns.
    Changed,
}

impl<S: Storage> IdentityFiles<S> {
    fn trust(&self, aci: &str) -> io::Result<Trust> {
        if let Some(b) = get(&self.st, &format!("trust/{aci}"))? {
            let k = |r: std::ops::Range<usize>| b.get(r).and_then(|x| <[u8; 33]>::try_from(x).ok());
            return Ok(Trust { approved: k(1..34), pending: if b.first().is_some_and(|f| f & 2 != 0) { k(34..67) } else { None }, verified: b.first().is_some_and(|f| f & 1 != 0) });
        }
        let rid = self.st.borrow().list("rid")?;
        for f in rid.iter().filter(|f| f.strip_prefix(aci).is_some_and(|r| r.starts_with('.'))) {
            if let Some(k) = get(&self.st, &format!("rid/{f}"))?.and_then(|b| <[u8; 33]>::try_from(b).ok()) { return Ok(Trust { approved: Some(k), ..Default::default() }); }
        }
        Ok(Trust::default())
    }
    fn trust_put(&self, aci: &str, t: &Trust) -> io::Result<()> {
        let mut b = vec![t.verified as u8 | 2 * t.pending.is_some() as u8];
        b.extend_from_slice(&t.approved.unwrap_or([0; 33]));
        if let Some(p) = &t.pending { b.extend_from_slice(p); }
        put(&self.st, &format!("trust/{aci}"), &b)
    }
    /// Record that `aci` presented `key`. Returns true when this is a NEW unapproved change. The first key seen is approved
    /// (TOFU); our own key (the phone, same account) is never flagged.
    fn observe(&self, aci: &str, key: &IdentityKey) -> io::Result<bool> {
        let k = <[u8; 33]>::try_from(&*key.serialize()).map_err(|_| io::ErrorKind::InvalidData)?;
        if *key == *self.pair.identity_key() { return Ok(false); }
        let old = self.trust(aci)?;
        let mut t = old.clone();
        match t.approved {
            None => t.approved = Some(k),
            Some(a) if a == k => { t.pending = None; } // back to the approved key (a restored backup)
            Some(_) if t.pending == Some(k) => return Ok(false),
            Some(_) => t.pending = Some(k),
        }
        let new_change = t.pending.is_some() && old.pending != t.pending;
        if (old.approved, old.pending) != (t.approved, t.pending) || get(&self.st, &format!("trust/{aci}"))?.is_none() { self.trust_put(aci, &t)?; }
        Ok(new_change)
    }

    pub fn trust_state(&self, aci: &str) -> TrustState {
        match self.trust(aci) { Ok(t) if t.pending.is_some() => TrustState::Changed, Ok(t) if t.verified => TrustState::Verified, _ => TrustState::Unverified }
    }
    /// The key to show a safety number for: the pending one while a change is unapproved, else the approved one.
    pub fn current_key(&self, aci: &str) -> Option<IdentityKey> {
        let t = self.trust(aci).ok()?;
        IdentityKey::decode(&t.pending.or(t.approved)?).ok()
    }
    /// The user accepts the new key (sending works again). A changed key is never "verified": that flag is cleared.
    pub fn approve(&self, aci: &str) -> Result<bool, Error> {
        let mut t = self.trust(aci).map_err(|e| Error::Io(e.to_string()))?;
        let Some(p) = t.pending.take() else { return Ok(false) };
        (t.approved, t.verified) = (Some(p), false);
        self.trust_put(aci, &t).map_err(|e| Error::Io(e.to_string()))?;
        Ok(true)
    }
    /// The user compared the safety numbers and they match. Refused while a change is pending (approve first).
    pub fn set_verified(&self, aci: &str, v: bool) -> Result<bool, Error> {
        let mut t = self.trust(aci).map_err(|e| Error::Io(e.to_string()))?;
        if t.pending.is_some() || t.approved.is_none() { return Ok(false); }
        t.verified = v;
        self.trust_put(aci, &t).map_err(|e| Error::Io(e.to_string()))?;
        Ok(true)
    }
    /// A bundle fetched for `aci` (sending side): note a different identity before libsignal rejects it, so the UI can offer approval.
    pub fn note_bundle_identity(&self, aci: &str, key: &IdentityKey) -> Result<bool, Error> {
        let c = self.observe(aci, key).map_err(|e| Error::Io(e.to_string()))?;
        if c { self.changed.set(true); }
        Ok(c)
    }
    /// True once per detected key change since the last call (feeds the diag label).
    pub fn take_changed(&self) -> bool { self.changed.replace(false) }
}

#[async_trait(?Send)]
impl<S: Storage> SessionStore for SessionFiles<S> {
    async fn load_session(&self, a: &ProtocolAddress) -> SResult<Option<SessionRecord>> {
        match get(&self.0, &format!("ses/{}", addr_file(a)?)).map_err(ioe)? {
            None => Ok(None),
            Some(b) if b.len() > MAX_SESSION_BYTES => Err(SignalProtocolError::InvalidState("load_session", "record too large".into())),
            Some(b) => SessionRecord::deserialize(&b).map(Some),
        }
    }
    async fn store_session(&mut self, a: &ProtocolAddress, r: &SessionRecord) -> SResult<()> {
        let b = r.serialize()?;
        if b.len() > MAX_SESSION_BYTES {
            return Err(SignalProtocolError::InvalidState("store_session", "record too large".into()));
        }
        put(&self.0, &format!("ses/{}", addr_file(a)?), &b).map_err(ioe)
    }
}

#[async_trait(?Send)]
impl<S: Storage> PreKeyStore for PreKeyFiles<S> {
    async fn get_pre_key(&self, id: PreKeyId) -> SResult<PreKeyRecord> {
        PreKeyRecord::deserialize(&get(&self.0, &format!("pk/{id}")).map_err(ioe)?.ok_or(SignalProtocolError::InvalidPreKeyId)?)
    }
    async fn save_pre_key(&mut self, id: PreKeyId, r: &PreKeyRecord) -> SResult<()> {
        put(&self.0, &format!("pk/{id}"), &r.serialize()?).map_err(ioe)
    }
    async fn remove_pre_key(&mut self, id: PreKeyId) -> SResult<()> {
        self.0.borrow_mut().remove(&format!("pk/{id}")).map_err(ioe)
    }
}

#[async_trait(?Send)]
impl<S: Storage> SignedPreKeyStore for SignedFiles<S> {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> SResult<SignedPreKeyRecord> {
        SignedPreKeyRecord::deserialize(&get(&self.0, &format!("spk/{id}")).map_err(ioe)?.ok_or(SignalProtocolError::InvalidSignedPreKeyId)?)
    }
    async fn save_signed_pre_key(&mut self, id: SignedPreKeyId, r: &SignedPreKeyRecord) -> SResult<()> {
        put(&self.0, &format!("spk/{id}"), &r.serialize()?).map_err(ioe)
    }
}

impl<S: Storage> KyberFiles<S> {
    /// Last-resort keys are never deleted when used (only their base keys are remembered).
    pub fn save_last_resort(&mut self, id: KyberPreKeyId, r: &KyberPreKeyRecord) -> SResult<()> {
        put(&self.0, &format!("klr/{id}"), &r.serialize()?).map_err(ioe)
    }
}

#[async_trait(?Send)]
impl<S: Storage> KyberPreKeyStore for KyberFiles<S> {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> SResult<KyberPreKeyRecord> {
        let b = match get(&self.0, &format!("kpk/{id}")).map_err(ioe)? {
            Some(b) => b,
            None => get(&self.0, &format!("klr/{id}")).map_err(ioe)?.ok_or(SignalProtocolError::InvalidKyberPreKeyId)?,
        };
        KyberPreKeyRecord::deserialize(&b)
    }
    /// One-time key (the trait has no way to say "last resort"; use `save_last_resort`).
    async fn save_kyber_pre_key(&mut self, id: KyberPreKeyId, r: &KyberPreKeyRecord) -> SResult<()> {
        put(&self.0, &format!("kpk/{id}"), &r.serialize()?).map_err(ioe)
    }
    async fn mark_kyber_pre_key_used(&mut self, id: KyberPreKeyId, _: SignedPreKeyId, base: &PublicKey) -> SResult<()> {
        if get(&self.0, &format!("kpk/{id}")).map_err(ioe)?.is_some() {
            return self.0.borrow_mut().remove(&format!("kpk/{id}")).map_err(ioe);
        }
        let (p, base) = (format!("klr_used/{id}"), base.serialize());
        let mut seen = get(&self.0, &p).map_err(ioe)?.unwrap_or_default();
        if seen.chunks(33).any(|c| c == &*base) {
            return Err(SignalProtocolError::InvalidMessage(libsignal_protocol::CiphertextMessageType::PreKey, "reused base key".into()));
        }
        seen.extend_from_slice(&base);
        let keep = seen.len().saturating_sub(MAX_KYBER_BASE_KEYS * 33);
        put(&self.0, &p, &seen[keep..]).map_err(ioe)
    }
}

fn lines_bool(b: &[u8], key: &str) -> Option<bool> {
    String::from_utf8_lossy(b).lines().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim() == key)
        .and_then(|(_, v)| match v.trim() { "true" => Some(true), "false" => Some(false), _ => None })
}

pub struct Store<S> {
    pub session: SessionFiles<S>,
    pub identity: IdentityFiles<S>,
    pub pre_key: PreKeyFiles<S>,
    pub signed: SignedFiles<S>,
    pub kyber: KyberFiles<S>,
    pub sender: crate::group::SenderKeyFiles<S>,
    st: Shared<S>,
}

impl<S: Storage> Store<S> {
    fn new(st: Shared<S>, pair: IdentityKeyPair, reg: u32) -> Self {
        Self {
            session: SessionFiles(st.clone()), pre_key: PreKeyFiles(st.clone()), signed: SignedFiles(st.clone()),
            kyber: KyberFiles(st.clone()), sender: crate::group::SenderKeyFiles(st.clone()), identity: IdentityFiles { st: st.clone(), pair, reg, changed: Default::default() }, st,
        }
    }

    /// Fresh store for `pair`. Overwrites an existing identity file (caller decides).
    pub fn create(storage: S, pair: IdentityKeyPair, reg: u32) -> Result<Self, Error> {
        let st = Rc::new(RefCell::new(storage));
        put(&st, "identity", &[&reg.to_be_bytes()[..], &pair.serialize()].concat()).map_err(|e| Error::Io(e.to_string()))?;
        Ok(Self::new(st, pair, reg))
    }

    pub fn open(storage: S) -> Result<Self, Error> {
        let st = Rc::new(RefCell::new(storage));
        let b = get(&st, "identity").map_err(|e| Error::Io(e.to_string()))?.ok_or(Error::BadMessage("no identity file"))?;
        if b.len() < 5 { return Err(Error::BadMessage("identity file")); }
        let pair = IdentityKeyPair::try_from(&b[4..])?;
        Ok(Self::new(st, pair, u32::from_be_bytes(b[..4].try_into().unwrap())))
    }

    /// Import the ACI half of a freshly linked `flow::Account` (identity, signed prekey, kyber last resort).
    pub fn from_account(storage: S, a: &crate::flow::Account) -> Result<Self, Error> {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        let d = |s: &str| B64.decode(s).map_err(|_| Error::BadMessage("account base64"));
        let mut s = Self::create(storage, IdentityKeyPair::try_from(&*d(&a.aci_identity)?)?, a.registration_id)?;
        let spk = SignedPreKeyRecord::deserialize(&d(&a.aci_signed_pre_key)?)?;
        let kpk = KyberPreKeyRecord::deserialize(&d(&a.aci_kyber_last_resort)?)?;
        block_on(s.signed.save_signed_pre_key(spk.id()?, &spk))?;
        s.kyber.save_last_resort(kpk.id()?, &kpk)?;
        Ok(s)
    }

    /// `key=value` lines in the `settings` file (written by hand or by the app); anything but `true`/`false` is the default.
    pub fn setting_bool(&self, key: &str, default: bool) -> bool { self.setting_opt(key).unwrap_or(default) }

    /// Same, but `None` when the user did not set the key (so a phone-synced value or a provisioning default can apply).
    pub fn setting_opt(&self, key: &str) -> Option<bool> { lines_bool(&get(&self.st, "settings").ok().flatten().unwrap_or_default(), key) }

    /// The phone's `SyncMessage.Configuration` (encrypted file `cfg`, same `key=value` lines): readReceipts, typingIndicators,
    /// unidentifiedDeliveryIndicators, linkPreviews. `None` = the phone never told us.
    pub fn cfg_opt(&self, key: &str) -> Option<bool> { lines_bool(&get(&self.st, "cfg").ok().flatten().unwrap_or_default(), key) }
    pub fn cfg_set(&self, key: &str, v: bool) -> Result<(), Error> {
        let old = get(&self.st, "cfg").map_err(|e| Error::Io(e.to_string()))?.unwrap_or_default();
        let mut out: String = String::from_utf8_lossy(&old).lines().filter(|l| l.split_once('=').is_some_and(|(k, _)| k != key)).map(|l| format!("{l}\n")).collect();
        out += &format!("{key}={v}\n");
        put(&self.st, "cfg", out.as_bytes()).map_err(|e| Error::Io(e.to_string()))
    }

    /// Is `aci` blocked? The phone's list (`blocked`, replaced by every sync) plus our own overrides (`blk_local`, lines `+aci` / `-aci`, the last
    /// one wins): a linked device cannot write the phone's block list (that lives in the Storage Service), so a block set here is local only.
    pub fn is_blocked(&self, aci: &str) -> bool {
        let phone = get(&self.st, "blocked").ok().flatten().is_some_and(|b| String::from_utf8_lossy(&b).lines().any(|l| l == aci));
        let local = get(&self.st, "blk_local").ok().flatten().and_then(|b| String::from_utf8_lossy(&b).lines().rev().find_map(|l| l.strip_prefix(['+', '-'])?.eq(aci).then(|| l.starts_with('+'))));
        local.unwrap_or(phone)
    }
    pub fn set_blocked(&self, acis: &[String]) -> Result<(), Error> {
        put(&self.st, "blocked", acis.iter().map(|a| format!("{a}\n")).collect::<String>().as_bytes()).map_err(|e| Error::Io(e.to_string()))
    }
    /// The user blocks / unblocks `aci` on this device (encrypted like every other file of the store).
    pub fn set_local_block(&self, aci: &str, block: bool) -> Result<(), Error> {
        let old = get(&self.st, "blk_local").map_err(|e| Error::Io(e.to_string()))?.unwrap_or_default();
        let mut out: String = String::from_utf8_lossy(&old).lines().filter(|l| l.get(1..) != Some(aci)).map(|l| format!("{l}\n")).collect();
        out += &format!("{}{aci}\n", if block { '+' } else { '-' });
        put(&self.st, "blk_local", out.as_bytes()).map_err(|e| Error::Io(e.to_string()))
    }

    pub fn shared(&self) -> Shared<S> { self.st.clone() }

    /// Device ids we hold a session for, for one account.
    pub fn sessions_for(&self, name: &str) -> Result<Vec<libsignal_protocol::DeviceId>, Error> {
        let l = self.st.borrow().list("ses").map_err(|e| Error::Io(e.to_string()))?;
        Ok(l.iter().filter_map(|f| f.strip_prefix(name)?.strip_prefix('.')?.parse::<u8>().ok()?.try_into().ok()).filter_map(|d: u8| libsignal_protocol::DeviceId::new(d).ok()).collect())
    }

    pub fn delete_session(&self, a: &ProtocolAddress) -> Result<(), Error> {
        let f = addr_file(a)?;
        self.st.borrow_mut().remove(&format!("ses/{f}")).map_err(|e| Error::Io(e.to_string()))
    }

    pub fn count(&self, dir: &str) -> usize {
        self.st.borrow().list(dir).map_or(0, |l| l.len())
    }

    /// Reserve `n` consecutive ids (`which`: 0 = one-time EC, 1 = one-time kyber). Persisted before use so ids never repeat.
    pub fn alloc_ids(&self, which: usize, n: u32) -> Result<u32, Error> {
        let mut m = get(&self.st, "meta").map_err(|e| Error::Io(e.to_string()))?.filter(|m| m.len() == 8).unwrap_or_else(|| [1u32.to_be_bytes(), 2u32.to_be_bytes()].concat());
        let r = which * 4..which * 4 + 4;
        let start = u32::from_be_bytes(m[r.clone()].try_into().unwrap());
        // ids are 24-bit; restart at 2 when the space runs out (only after 16M keys)
        let start = if start + n >= 0xFF_FFFF { 2 } else { start };
        m[r].copy_from_slice(&(start + n).to_be_bytes());
        put(&self.st, "meta", &m).map_err(|e| Error::Io(e.to_string()))?;
        Ok(start)
    }
}

// ---- message DB -------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    /// Sender-side timestamp in ms; with `outgoing` it identifies the message (dedupe key).
    pub ts: u64,
    pub outgoing: bool,
    /// For a call-history entry the call id in decimal (the key `upsert_call` updates by); the text otherwise.
    pub body: String,
    /// `Some` = system line in the thread ("Llamada perdida"), not a text.
    pub call: Option<crate::call::CallState>,
    /// Encoded `AttachmentPointer` (metadata only; the blob is never stored).
    pub att: Option<Vec<u8>>,
    /// Receipt level 0..=2, stored in flag bits 5-6. Outgoing: 0 sent, 1 delivered, 2 read by the peer.
    /// Incoming: 0 not yet read here, 2 read (the READ receipt was sent, or the phone told us it was read).
    pub rcpt: u8,
    /// Group threads only: the sender's ACI (16 bytes); `None` in 1:1 threads and for our own messages. Flag bit 7.
    pub from: Option<[u8; 16]>,
    /// Disappearing message: (timer in seconds, start in ms). Start 0 = the timer has not started (an incoming message starts it
    /// when it is first read here or on the phone; our own start at send). Expired = start + timer <= now. See `expired`.
    pub exp: Option<(u32, u64)>,
}

impl Message {
    pub fn expired(&self, now_ms: u64) -> bool { self.exp.is_some_and(|(s, start)| start > 0 && start.saturating_add(s as u64 * 1000) <= now_ms) }
}

fn wall_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64) }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Upsert { Offer, Hangup, Sync }

/// Append-only log per conversation (`msg/<thread>`), trimmed to the last `MAX_THREAD_MESSAGES` on append.
/// Record: ts u64 BE | flags u8 (bit0 = outgoing, bits1-3 = call state, 0 = text; bit4 = attachment; bits5-6 = receipt level; bit7 = group sender) | len u32 BE | body | [att len u16 BE | pointer] | [sender 16 bytes] | [expiry: timer u32 BE | start u64 BE].
/// All eight flag bits are taken; the expiry trailer is announced by bit 31 of `len` (bodies are capped at 8 KiB, so no old record has it set).
pub struct MessageDb<S>(Shared<S>);

impl<S: Storage> MessageDb<S> {
    pub fn new(st: Shared<S>) -> Self { Self(st) }

    fn path(thread: &str) -> Result<String, Error> {
        if thread.is_empty() || thread.len() > 72 || !thread.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return Err(Error::BadMessage("thread id"));
        }
        Ok(format!("msg/{thread}"))
    }

    /// The thread's messages that have not expired (what the UI shows). The log itself keeps an expired message until `sweep`.
    pub fn load(&self, thread: &str) -> Result<Vec<Message>, Error> {
        let now = wall_ms();
        Ok(self.load_all(thread)?.into_iter().filter(|m| !m.expired(now)).collect())
    }

    /// Every record in the log, expired ones included (read-modify-write paths and `sweep`).
    pub fn load_all(&self, thread: &str) -> Result<Vec<Message>, Error> {
        let b = get(&self.0, &Self::path(thread)?).map_err(|e| Error::Io(e.to_string()))?.unwrap_or_default();
        let (mut out, mut r) = (vec![], &b[..]);
        // a truncated tail (crash mid-write is impossible with tmp+rename, but be tolerant) just ends the log
        while r.len() >= 13 {
            let raw = u32::from_be_bytes(r[9..13].try_into().unwrap());
            let (n, has_exp) = ((raw & 0x7fff_ffff) as usize, raw >> 31 == 1);
            if r.len() < 13 + n { break; }
            let (mut end, mut att) = (13 + n, None);
            if r[8] & 0x10 != 0 {
                let Some(l) = r.get(end..end + 2).map(|x| u16::from_be_bytes([x[0], x[1]]) as usize) else { break };
                let Some(a) = r.get(end + 2..end + 2 + l) else { break };
                att = Some(a.to_vec());
                end += 2 + l;
            }
            let mut from = None;
            if r[8] & 0x80 != 0 {
                let Some(f) = r.get(end..end + 16) else { break };
                from = f.try_into().ok();
                end += 16;
            }
            let mut exp = None;
            if has_exp {
                let Some(x) = r.get(end..end + 12) else { break };
                exp = Some((u32::from_be_bytes(x[..4].try_into().unwrap()), u64::from_be_bytes(x[4..].try_into().unwrap())));
                end += 12;
            }
            out.push(Message { ts: u64::from_be_bytes(r[..8].try_into().unwrap()), outgoing: r[8] & 1 == 1, call: crate::call::CallState::from_bits(r[8] >> 1 & 7), body: String::from_utf8_lossy(&r[13..13 + n]).into_owned(), att, rcpt: r[8] >> 5 & 3, from, exp });
            r = &r[end..];
        }
        Ok(out)
    }

    /// Returns false if the message was already stored (redelivery).
    pub fn append(&mut self, thread: &str, m: &Message) -> Result<bool, Error> {
        let mut all = self.load_all(thread)?;
        if all.iter().any(|x| x.ts == m.ts && x.outgoing == m.outgoing && x.from == m.from) { return Ok(false); }
        let mut m = m.clone();
        if m.att.as_ref().is_some_and(|a| a.len() > MAX_POINTER) { m.att = None; }
        if m.body.len() > MAX_BODY {
            let mut n = MAX_BODY;
            while !m.body.is_char_boundary(n) { n -= 1; }
            m.body.truncate(n);
        }
        all.push(m);
        self.save(thread, &all)?;
        Ok(true)
    }

    fn save(&self, thread: &str, all: &[Message]) -> Result<(), Error> {
        let skip = all.len().saturating_sub(MAX_THREAD_MESSAGES);
        let mut out = vec![];
        for m in &all[skip..] {
            out.extend_from_slice(&m.ts.to_be_bytes());
            out.push(m.outgoing as u8 | m.call.map_or(0, |c| (c as u8) << 1) | 0x10 * m.att.is_some() as u8 | (m.rcpt.min(2) << 5) | 0x80 * m.from.is_some() as u8);
            out.extend_from_slice(&(m.body.len() as u32 | 0x8000_0000 * m.exp.is_some() as u32).to_be_bytes());
            out.extend_from_slice(m.body.as_bytes());
            if let Some(a) = &m.att { out.extend_from_slice(&(a.len() as u16).to_be_bytes()); out.extend_from_slice(a); }
            if let Some(f) = &m.from { out.extend_from_slice(f); }
            if let Some((s, start)) = m.exp { out.extend_from_slice(&s.to_be_bytes()); out.extend_from_slice(&start.to_be_bytes()); }
        }
        put(&self.0, &Self::path(thread)?, &out).map_err(|e| Error::Io(e.to_string()))
    }

    /// Insert or update the history line of call `id` (see `Upsert`). Returns whether anything changed.
    pub fn upsert_call(&mut self, thread: &str, id: u64, ts: u64, state: crate::call::CallState, how: Upsert) -> Result<bool, Error> {
        use crate::call::CallState::*;
        let mut all = self.load_all(thread)?;
        let key = id.to_string();
        match (all.iter_mut().find(|m| m.call.is_some() && m.body == key), how) {
            (Some(m), _) if m.call == Some(state) => return Ok(false),
            (Some(m), Upsert::Sync) if !(m.call == Some(Declined) && state == Missed) => m.call = Some(state), // phone's word wins, except that we did decline it
            (Some(m), Upsert::Hangup) if m.call == Some(Ringing) => m.call = Some(state),
            (Some(_), _) => return Ok(false),
            (None, Upsert::Hangup) => return Ok(false), // hangup for a call we never saw an offer for
            (None, _) => all.push(Message { ts, outgoing: state.outgoing(), body: key, call: Some(state), ..Default::default() }),
        }
        self.save(thread, &all)?;
        Ok(true)
    }

    /// Raise the receipt level of the messages `ts` in `thread` (never lowers it). `outgoing` selects which side of the thread
    /// the timestamps belong to. Returns how many records changed.
    pub fn set_rcpt(&mut self, thread: &str, ts: &[u64], outgoing: bool, level: u8) -> Result<usize, Error> {
        let mut all = self.load_all(thread)?;
        let mut n = 0;
        for m in all.iter_mut().filter(|m| m.call.is_none() && m.outgoing == outgoing && ts.contains(&m.ts) && m.rcpt < level.min(2)) { m.rcpt = level.min(2); n += 1; }
        if n > 0 { self.save(thread, &all)?; }
        Ok(n)
    }

    /// Start the timer of this thread's incoming messages that have one and have not started (`only`: just those timestamps).
    /// Returns how many started. Called when the user reads them here (chat open) or the phone says it read them.
    pub fn start_expiry(&mut self, thread: &str, only: Option<&[u64]>, now_ms: u64) -> Result<usize, Error> {
        let mut all = self.load_all(thread)?;
        let mut n = 0;
        for m in all.iter_mut().filter(|m| !m.outgoing && only.is_none_or(|t| t.contains(&m.ts))) {
            if let Some((_, start)) = m.exp.as_mut().filter(|e| e.1 == 0) { *start = now_ms.max(1); n += 1; }
        }
        if n > 0 { self.save(thread, &all)?; }
        Ok(n)
    }

    /// At most this many group threads exist on the SD for groups we only know from incoming messages: a stranger can invent master keys
    /// (no membership check is possible), so beyond it messages for a NEW group are ignored (existing groups are unaffected).
    pub fn group_thread_allowed(&self, thread: &str) -> bool {
        let l = self.0.borrow().list("msg").unwrap_or_default();
        l.iter().any(|t| t == thread) || l.iter().filter(|t| t.starts_with("g-")).count() < MAX_GROUP_THREADS
    }

    /// Delete the expired records of `thread`; returns them (the caller drops whatever it cached for them).
    /// `Err(BadMessage("clock"))` (nothing deleted): a record is newer than `now_ms` (tolerance `CLOCK_SLACK_MS`), so the clock went backwards or is
    /// wrong and "expired" cannot be trusted. Only threads that hold a timed message are checked. (Incoming `ts` is the sender's, so a sender
    /// with a far-future clock only stops the sweep in their own thread, where `load` still hides what is due.)
    pub fn sweep(&mut self, thread: &str, now_ms: u64) -> Result<Vec<Message>, Error> {
        let all = self.load_all(thread)?;
        if all.iter().any(|m| m.exp.is_some()) && all.iter().any(|m| m.ts > now_ms.saturating_add(CLOCK_SLACK_MS) || m.exp.is_some_and(|(_, s)| s > now_ms.saturating_add(CLOCK_SLACK_MS))) { return Err(Error::BadMessage("clock")); }
        let (gone, keep): (Vec<_>, Vec<_>) = all.into_iter().partition(|m| m.expired(now_ms));
        if !gone.is_empty() { self.save(thread, &keep)?; }
        Ok(gone)
    }

    fn tpath(thread: &str) -> Result<String, Error> { Self::path(thread).map(|p| p.replacen("msg/", "tt/", 1)) }

    /// The thread's disappearing-messages timer from the last accepted update: (seconds, version). (0, 0) = never set.
    pub fn timer(&self, thread: &str) -> (u32, u32) {
        Self::tpath(thread).ok().and_then(|p| get(&self.0, &p).ok().flatten()).filter(|b| b.len() == 8)
            .map_or((0, 0), |b| (u32::from_be_bytes(b[..4].try_into().unwrap()), u32::from_be_bytes(b[4..].try_into().unwrap())))
    }
    pub fn set_timer(&mut self, thread: &str, secs: u32, version: u32) -> Result<(), Error> {
        put(&self.0, &Self::tpath(thread)?, &[secs.to_be_bytes(), version.to_be_bytes()].concat()).map_err(|e| Error::Io(e.to_string()))
    }
    /// Apply a timer carried by a message or a timer-update message, with Signal-Desktop's rule (updateExpirationTimer, "set by other"):
    /// a missing/zero version is ignored, an older one than ours is ignored, an equal or newer one wins (equal + different timer = "glare",
    /// the timer still follows). Returns whether the thread's timer changed.
    pub fn apply_timer(&mut self, thread: &str, secs: u32, version: u32) -> Result<bool, Error> {
        let (cs, cv) = self.timer(thread);
        if version == 0 || (cv != 0 && version < cv) || (version == cv && secs == cs) { return Ok(false); }
        self.set_timer(thread, secs, version)?;
        Ok(secs != cs)
    }

    /// Conversations, most recently active first: (thread id, last message).
    pub fn threads(&self) -> Result<Vec<(String, Message)>, Error> {
        let l = self.0.borrow().list("msg").map_err(|e| Error::Io(e.to_string()))?;
        let mut v: Vec<_> = l.into_iter().filter_map(|t| { let last = self.load(&t).ok()?.pop()?; Some((t, last)) }).collect();
        v.sort_by(|a, b| b.1.ts.cmp(&a.1.ts));
        Ok(v)
    }
}

// Content padding (0x80 then zeros). Lives here only because receive and send share it.
pub fn unpad(mut p: Vec<u8>) -> Result<Vec<u8>, Error> {
    while p.last() == Some(&0) { p.pop(); }
    if p.pop() != Some(0x80) { return Err(Error::BadPadding); }
    Ok(p)
}
pub fn pad(mut p: Vec<u8>) -> Vec<u8> {
    p.push(0x80);
    p.resize(p.len().div_ceil(80) * 80, 0);
    p
}

/// The 60-digit safety number of the conversation with `remote_aci`, as Signal shows it (ACI based, fingerprint version 2, 5200
/// iterations: Signal-Android VerifyDisplayScreenViewModel). Identifiers are the 16 raw ACI bytes. Both sides compute the same string.
/// About 5200 SHA-512 rounds per key: tens of milliseconds on a PC, noticeable (a second or so) on the 3DS, so call it once per screen.
pub fn safety_number(local_aci: &str, local_key: &IdentityKey, remote_aci: &str, remote_key: &IdentityKey) -> Option<String> {
    let id = |a: &str| crate::profile::uuid_bytes(a);
    libsignal_protocol::Fingerprint::new(2, 5200, &id(local_aci)?, local_key, &id(remote_aci)?, remote_key).ok()?.display_string().ok()
}

#[cfg(test)]
mod trust_tests {
    use super::*;
    fn pair() -> IdentityKeyPair { IdentityKeyPair::generate(&mut rand::rng()) }
    fn addr(n: &str, d: u8) -> ProtocolAddress { ProtocolAddress::new(n.into(), libsignal_protocol::DeviceId::new(d).unwrap()) }
    const BOB: &str = "bbbbbbbb-2222-4222-8333-555555555555";

    #[test]
    fn legacy_rid_seeds_trust_and_the_rules_match_signal_android() {
        let t = crate::e2e::Tmp::new("trust");
        let mut s = Store::create(t.fs(), pair(), 7).unwrap();
        let (old, new) = (*pair().identity_key(), *pair().identity_key());
        // a store written by the previous version: only rid/<aci>.<dev>, no trust file
        put(&s.shared(), &format!("rid/{BOB}.1"), &old.serialize()).unwrap();
        let st = |s: &Store<crate::store::FsStorage>| s.identity.trust_state(BOB);
        assert_eq!(st(&s), TrustState::Unverified);
        let a = addr(BOB, 1);
        assert!(block_on(s.identity.is_trusted_identity(&a, &old, Direction::Sending)).unwrap());
        assert!(!block_on(s.identity.is_trusted_identity(&a, &new, Direction::Sending)).unwrap(), "unknown key: no send");
        assert!(block_on(s.identity.is_trusted_identity(&a, &new, Direction::Receiving)).unwrap(), "receiving always accepts");
        // receiving it records the change; the first key stays the approved one until the user approves
        assert!(matches!(block_on(s.identity.save_identity(&a, &new)).unwrap(), IdentityChange::ReplacedExisting));
        assert!(s.identity.take_changed() && !s.identity.take_changed());
        assert_eq!((st(&s), s.identity.current_key(BOB)), (TrustState::Changed, Some(new)));
        assert!(!block_on(s.identity.is_trusted_identity(&a, &new, Direction::Sending)).unwrap());
        assert!(!block_on(s.identity.is_trusted_identity(&a, &old, Direction::Sending)).unwrap(), "while pending nothing is sent, not even to the old key");
        // the same new key again is not a new event; a second device (no rid yet) sees the same ACI-level state
        block_on(s.identity.save_identity(&a, &new)).unwrap();
        block_on(s.identity.save_identity(&addr(BOB, 2), &new)).unwrap();
        assert!(!s.identity.take_changed());
        // survives a reopen; approve unblocks; verified needs an approved key and is cleared by the next change
        let mut s = Store::open(t.fs()).unwrap();
        assert_eq!(st(&s), TrustState::Changed);
        assert!(!s.identity.set_verified(BOB, true).unwrap());
        assert!(s.identity.approve(BOB).unwrap() && !s.identity.approve(BOB).unwrap());
        assert!(block_on(s.identity.is_trusted_identity(&a, &new, Direction::Sending)).unwrap());
        assert!(s.identity.set_verified(BOB, true).unwrap());
        assert_eq!(st(&s), TrustState::Verified);
        block_on(s.identity.save_identity(&a, &old)).unwrap();
        assert_eq!(st(&s), TrustState::Changed);
        s.identity.approve(BOB).unwrap();
        assert_eq!(st(&s), TrustState::Unverified);
        assert!(s.identity.take_changed());
        // our own key (the phone shares our identity) is never flagged, and a brand-new contact is trusted on first use
        let me = *s.identity.pair.identity_key();
        block_on(s.identity.save_identity(&addr("aaaaaaaa-1111-4222-8333-444444444444", 1), &me)).unwrap();
        assert!(!s.identity.take_changed());
        block_on(s.identity.save_identity(&addr("cccccccc-2222-4222-8333-666666666666", 1), &new)).unwrap();
        assert!(!s.identity.take_changed());
    }

    #[test]
    fn safety_number_is_60_digits_and_identical_on_both_sides() {
        let (a, b) = (pair(), pair());
        let (aa, ba) = ("aaaaaaaa-1111-4222-8333-444444444444", BOB);
        let x = safety_number(aa, a.identity_key(), ba, b.identity_key()).unwrap();
        let y = safety_number(ba, b.identity_key(), aa, a.identity_key()).unwrap();
        assert_eq!(x, y);
        assert!(x.len() == 60 && x.bytes().all(|c| c.is_ascii_digit()));
        assert_ne!(x, safety_number(aa, a.identity_key(), ba, pair().identity_key()).unwrap());
        assert!(safety_number("not-an-aci", a.identity_key(), ba, b.identity_key()).is_none());
    }
}
