//! What the UI needs from the messaging layer. The real store implements `Backend` later.
use std::{cell::Cell, rc::Rc};
use tresigma_core::attach::Kind;
use tresigma_media::Rgb;

#[derive(Clone)]
/// `avatar`: profile photo thumbnail (<= 24x24), None = coloured initials.
/// `group`: a Signal group (receive-only for now: the chat is read-only).
pub struct Thread { pub id: u32, pub name: String, pub last: String, pub ts: u64, pub unread: u32, pub avatar: Option<Rc<Rgb>>, pub group: bool, /** safety-number state of a 1:1 contact */ pub trust: tresigma_core::store::TrustState, /** disappearing-messages timer of the conversation in seconds, 0 = off */ pub timer: u32, /** blocked by the user or the phone: incoming messages are dropped */ pub blocked: bool }
#[derive(Clone)]
/// `call`: a call-history line ("Llamada perdida"), drawn as a centred system line instead of a bubble.
/// `state` (own messages): 0 = not sent yet, 1 = sent, 2 = delivered, 3 = read.
/// `who`: sender name shown above an incoming bubble in a group (empty elsewhere).
pub struct Msg { /** disappearing message: (timer in s, start in ms; 0 = not started yet) */ pub exp: Option<(u32, u64)>, pub state: u8, pub from_me: bool, pub text: String, pub ts: u64, pub call: bool, pub att: Option<AttInfo>, /** exact ms timestamp: message key */ pub ms: u64, pub who: String }
/// Attachment metadata for a bubble (no blob). `thumb` is filled once the user has opened it in this session.
#[derive(Clone)]
pub struct AttInfo { pub kind: Kind, pub dur_ms: u32, pub bars: Vec<u8>, pub w: u32, pub h: u32, pub thumb: Option<Rc<Rgb>>, /** an automatic preview is queued or running */ pub pending: bool, /** BlurHash placeholder (64x64) until the preview arrives */ pub blur: Option<Rc<Rgb>> }
#[derive(Clone)]
pub enum AttStatus {
    Idle,
    /// A step is running (text shown in the header).
    Busy(String),
    Err(String),
    /// Decoded image to show fullscreen.
    Image(Rc<Rgb>),
    Audio { ts: u64, paused: bool, pos_ms: u32 },
}

/// Voice-note recorder / uploader as the UI sees it (`Backend::voice_*`).
#[derive(Clone, PartialEq, Debug)]
pub enum VoiceState {
    Idle,
    /// `level` 0..=255 (recent peak), `bars` the waveform so far (one byte per 100 ms).
    Recording { ms: u32, level: u8, bars: Vec<u8> },
    /// Stopped: can be sent, re-recorded or discarded.
    Ready { ms: u32 },
    /// Encrypting / uploading, with percentage.
    Working { text: String, pct: u32 },
    /// Handed to the send queue.
    Sent,
    Err(String),
}

/// Passphrase gate in front of everything else. `Setup`: no passphrase yet (`migrate`: unencrypted data from an older version was found).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockState { Open, Unlock, Setup { migrate: bool } }

pub trait Backend {
    fn lock_state(&self) -> LockState { LockState::Open }
    /// Seconds until the next unlock attempt is allowed (backoff after failures).
    fn lock_wait(&self) -> u32 { 0 }
    /// Blocking (Argon2id, about a second): the UI draws a "working" frame first. `Err` = text for the user.
    fn unlock(&mut self, _pass: &str) -> Result<(), String> { Ok(()) }
    /// First-run passphrase (also encrypts legacy data when `LockState::Setup { migrate: true }`).
    fn set_pass(&mut self, _pass: &str) -> Result<(), String> { Ok(()) }
    /// Zeroize the data key, drop engine, sockets and decrypted caches.
    fn lock(&mut self) {}
    /// Idle time after which the UI locks (`lock.idle_minutes`); None = never (mock).
    fn idle_limit(&self) -> Option<std::time::Duration> { None }
    /// True while the user is pressing/touching: the backend should postpone background work.
    fn ui_busy(&mut self, _busy: bool) {}
    /// Lines describing what the app keeps on the SD (sizes, message counts).
    fn storage_report(&self) -> Vec<String> { vec![] }
    /// Remove this device from the Signal account and wipe the local data (`keep_history`: keep chats and photos; `local_only`: do not call Signal, e.g. the phone already removed this device). The app locks afterwards.
    fn unlink(&mut self, _keep_history: bool, _local_only: bool) -> Result<(), String> { Err("no disponible".into()) }
    /// The app is about to exit: persist everything pending.
    fn shutdown(&mut self) {}
    fn list_threads(&self) -> Vec<Thread>;
    fn messages(&self, thread: u32) -> Vec<Msg>;
    fn send_text(&mut self, thread: u32, text: &str);
    /// The 60-digit safety number of the 1:1 `thread` (blocking: ~10k SHA-512 rounds), None for groups / unknown keys.
    fn safety_number(&self, _thread: u32) -> Option<String> { None }
    /// Accept the contact's new identity key (sending is blocked until then).
    fn approve_key(&mut self, _thread: u32) {}
    /// Block (`true`) / unblock the 1:1 `thread` on this device: its incoming messages are dropped after decrypt, nothing is sent to it.
    fn set_blocked(&mut self, _thread: u32, _b: bool) {}
    /// The user compared the safety numbers (`true`) or withdraws that (`false`).
    fn set_verified(&mut self, _thread: u32, _v: bool) {}
    /// The chat of `thread` is on screen: mark its messages read (and send READ receipts if enabled).
    fn chat_opened(&mut self, _thread: u32) {}
    /// Our own display name and profile photo (header), if known.
    fn me(&self) -> Option<(String, Option<Rc<Rgb>>)> { None }
    fn status(&self) -> String;
    /// Download + decrypt + decode (or play) the attachment of message `ts`, one bounded step per `tick`.
    fn att_open(&mut self, _thread: u32, _ts: u64) {}
    /// Pause/resume the voice note being played.
    fn att_toggle(&mut self) {}
    /// Close the image viewer / stop audio / cancel the download.
    fn att_stop(&mut self) {}
    fn att_status(&self) -> AttStatus { AttStatus::Idle }
    /// Voice notes: start recording from the mic (stops any playback). `Err` = text for the user.
    fn voice_start(&mut self) -> Result<(), String> { Err("Sin microfono".into()) }
    /// Stop recording (the clip stays in `Ready`).
    fn voice_stop(&mut self) {}
    /// Encrypt + upload the clip and queue it for `thread`.
    fn voice_send(&mut self, _thread: u32) {}
    /// Discard the clip / abort the upload / acknowledge `Sent` or `Err`.
    fn voice_cancel(&mut self) {}
    fn voice_status(&self) -> VoiceState { VoiceState::Idle }
    /// `sgnl://linkdevice?...` to show as QR while unlinked.
    fn link_url(&self) -> Option<String> { None }
    fn linked(&self) -> bool { true }
    /// Called once per frame to poll the network/store.
    /// Returns true when something changed (new message, link state...).
    fn tick(&mut self) -> bool { false }
    /// A one-shot notice for the top-screen toast (incoming call), if one is pending.
    fn take_toast(&mut self) -> Option<String> { None }
}

/// In-memory data for the demo / UI work without a Signal account.
pub struct Mock { threads: Vec<(Thread, Vec<Msg>)>, ticks: Cell<u32>, now: u64 }

impl Mock {
    pub fn new() -> Self {
        let t0 = 1_766_000_000u64 / 86400 * 86400 + 9 * 3600 + 5 * 60;
        let c = |id, name: &str, un, msgs: &[(bool, &str)]| {
            let m: Vec<Msg> = msgs.iter().enumerate().map(|(i, (me, t))| Msg { exp: None, state: if *me { 3 } else { 0 }, from_me: *me, text: t.to_string(), ts: t0 + i as u64 * 97 + id as u64 * 600, call: false, att: None, ms: 0, who: String::new() }).collect();
            let l = m.last().unwrap().clone();
            (Thread { id, name: name.into(), last: l.text, ts: l.ts, unread: un, avatar: None, group: name.starts_with("Grupo"), trust: tresigma_core::store::TrustState::Unverified, timer: 0, blocked: false }, m)
        };
        let threads = vec![
            c(1, "Mamá", 2, &[(false, "¿Ya llegaste a casa?"), (true, "Sí, mamá, hace un rato. ¡Ya cené también!"), (false, "Qué bien. Mañana te llamo con calma, que tengo que contarte lo del viaje a Cádiz."), (false, "Ah, y no olvides el cumpleaños de la abuela"), (true, "Tranquila, ya lo apunté."), (false, "Un beso fuerte, cariño. Descansa y abrígate que mañana refresca.")]),
            c(2, "Grupo Senderismo", 0, &[(false, "Quedamos a las 8:00 en la estación"), (false, "Llevad agua y bocadillo, la ruta son 18 km"), (true, "Allí estaré. ¿Alguien tiene sitio en el coche?"), (false, "Yo, dos plazas libres")]),
            c(3, "Álvaro Núñez", 1, &[(true, "¿Has visto el partido de ayer?"), (false, "¡Increíble! Ñoño el portero, eh"), (false, "Mañana lo comentamos con unas cañas")]),
            c(4, "Banco", 0, &[(false, "Su código de verificación es 482913")]),
            c(5, "Lucía", 0, &[(true, "Mándame la foto cuando puedas"), (false, "Vale, te la paso luego desde el ordenador")]),
            c(6, "Pedro (trabajo)", 0, &[(false, "Reunión movida a las 16:30"), (true, "Perfecto, gracias por avisar")]),
            c(7, "Familia", 5, &[(false, "¡Feliz Navidad a todos!"), (false, "Comemos en casa de la tía a las 14:00")]),
        ];
        Mock { threads, ticks: Cell::new(0), now: t0 + 3600 }
    }
}

impl Backend for Mock {
    fn list_threads(&self) -> Vec<Thread> { self.threads.iter().map(|t| t.0.clone()).collect() }
    fn messages(&self, id: u32) -> Vec<Msg> { self.threads.iter().find(|t| t.0.id == id).map_or(vec![], |t| t.1.clone()) }
    fn send_text(&mut self, id: u32, text: &str) {
        self.now += 60;
        let now = self.now;
        if let Some(t) = self.threads.iter_mut().find(|t| t.0.id == id) {
            t.1.push(Msg { exp: None, state: 1, from_me: true, text: text.into(), ts: now, call: false, att: None, ms: 0, who: String::new() });
            t.0.last = text.into(); t.0.ts = now; t.0.unread = 0;
        }
    }
    fn status(&self) -> String { if self.linked() { "Mock: sin conexion (datos de prueba)".into() } else { "Esperando escaneo del QR...".into() } }
    fn link_url(&self) -> Option<String> { Some("sgnl://linkdevice?uuid=mock-0000-1111&pub_key=BQmockmockmockmockmockmockmockmockmockmockmo".into()) }
    fn linked(&self) -> bool { self.ticks.get() > 60 }
    fn tick(&mut self) -> bool { let t = self.ticks.get().saturating_add(1); self.ticks.set(t); t == 61 }
}
