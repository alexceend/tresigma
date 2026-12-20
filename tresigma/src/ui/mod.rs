//! tresigma UI (phase 3): link / conversation list / chat / touch keyboard, drawn straight into the
//! 3DS framebuffers. Plug a real store in by implementing `Backend`; entry point is `run`.
#![allow(dead_code)]
pub mod backend;
mod font_data;
pub mod gfx;
mod kbd;
pub mod about;
mod voice;

use tresigma_core::store::TrustState;
use backend::{AttInfo, AttStatus, Backend, LockState, Msg, Thread};
use std::{sync::atomic::{AtomicBool, Ordering}, time::{Duration, Instant}};
use zeroize::{Zeroize, Zeroizing};
use tresigma_core::attach::Kind;
/// App icon, 18x18 RGB888 pre-composited on the header PANEL colour.
static LOGO: &[u8; 18 * 18 * 3] = include_bytes!("logo18.rgb");
use ctru::prelude::*;
use gfx::*;
use kbd::{Kbd, KbdEv};
use qrcode::{Color, EcLevel, QrCode};

/// One frame of input (physical keys + touch), so a demo script can drive the same code path.
#[derive(Clone)]
pub struct Input { pub down: KeyPad, pub held: KeyPad, pub touch: Option<(i32, i32)>, pub tdown: bool }
impl Input { fn any(&self) -> bool { !self.down.is_empty() || !self.held.is_empty() || self.touch.is_some() } }

#[derive(PartialEq, Clone, Copy)]
pub enum Scr { Link, List, Chat, Viewer, Rec, Safety, About, Account }

type R4 = (i32, i32, i32, i32);
fn inr(r: R4, t: Option<(i32, i32)>) -> bool { t.is_some_and(|(x, y)| x >= r.0 && x < r.0 + r.2 && y >= r.1 && y < r.1 + r.3) }

const LIST_ROW: i32 = 46; // bottom screen row height
const TOP_ROW: i32 = 26;
const TOP_ROWS: usize = 6;
const BOT_ROWS: usize = 5;
const R_UP: R4 = (288, 0, 32, 120);
const R_DN: R4 = (288, 120, 32, 120);
const R_DRAFT: R4 = (4, 6, 312, 66);
const R_SEND: R4 = (4, 84, 100, 40);
const R_WRITE: R4 = (108, 84, 100, 40);
const R_SEC: R4 = (212, 84, 104, 40);
const R_SAFE_OK: R4 = (4, 20, 312, 60);
const R_SAFE_BLOCK: R4 = (4, 136, 312, 44);
const R_ABOUT_UP: R4 = (4, 20, 152, 70);
const R_ABOUT_DN: R4 = (164, 20, 152, 70);
const R_ABOUT_BACK: R4 = (4, 190, 312, 40);
const R_SAFE_BACK: R4 = (4, 190, 312, 40);
const R_ATT: R4 = (4, 134, 152, 40);
const R_NXT: R4 = (164, 134, 152, 40);
const R_BACK: R4 = (4, 190, 152, 40);
const R_REC: R4 = (164, 190, 152, 40);
const BUBBLE_W: i32 = 250;
const TOAST_FRAMES: u32 = 360;

/// Set by the APT hook when the console sleeps (lid closed) or the app is suspended (HOME): lock on the next frame.
static SLEEP: AtomicBool = AtomicBool::new(false);
#[repr(C)]
struct AptCookie { next: *mut AptCookie, cb: Option<unsafe extern "C" fn(u32, *mut core::ffi::c_void)>, param: *mut core::ffi::c_void }
static mut COOKIE: AptCookie = AptCookie { next: core::ptr::null_mut(), cb: None, param: core::ptr::null_mut() };
extern "C" { fn aptMainLoop() -> bool; fn aptHook(c: *mut AptCookie, cb: unsafe extern "C" fn(u32, *mut core::ffi::c_void), p: *mut core::ffi::c_void); }
unsafe extern "C" fn on_apt(hook: u32, _: *mut core::ffi::c_void) {
    if hook == 0 || hook == 2 { SLEEP.store(true, Ordering::SeqCst); } // APTHOOK_ONSUSPEND, APTHOOK_ONSLEEP
}
/// Register the sleep/suspend hook (once). Hooks only fire from `aptMainLoop`, which the frame loops call.
pub fn install_apt_hook() { unsafe { aptHook(&raw mut COOKIE, on_apt, core::ptr::null_mut()); } }
/// False when the system asks the app to exit.
pub fn apt_alive() -> bool { unsafe { aptMainLoop() } }

#[derive(PartialEq, Clone, Copy)]
enum LStage { Entry, Confirm }
/// Passphrase entry state. Strings are pre-sized (400 bytes = 100 chars x 4) so they never reallocate and leave stray copies;
/// they are wiped (`zeroize`) after each use.
struct Lk { kbd: Kbd, stage: LStage, pass: Zeroizing<String>, first: Zeroizing<String>, msg: String, work: bool, shown_wait: u32 }
impl Lk {
    fn new() -> Self { let mut kbd = Kbd::default(); kbd.mask = true; Lk { kbd, stage: LStage::Entry, pass: Zeroizing::new(String::with_capacity(400)), first: Zeroizing::new(String::with_capacity(400)), msg: String::new(), work: false, shown_wait: 0 } }
} // ~6 s at 60 fps

struct Chat { id: u32, timer: u32, group: bool, blocked: bool, trust: tresigma_core::store::TrustState, name: String, avatar: Option<std::rc::Rc<tresigma_media::Rgb>>, msgs: Vec<Msg>, lines: Vec<Vec<String>>, scroll: i32, sel: Option<usize> }

/// (width, height) of the media row inside a bubble.
/// Two little heads: marks a group in the conversation list, drawn over the avatar's bottom-right corner.
fn group_badge(cv: &mut Canvas, x: i32, y: i32) {
    cv.rrect(x, y, 14, 12, BG);
    cv.rrect(x + 1, y + 1, 12, 10, ACC);
    for hx in [x + 3, x + 8] { cv.fill(hx, y + 2, 3, 3, ONMINE); cv.fill(hx - 1, y + 6, 5, 3, ONMINE); }
}

/// Red "!" badge over an avatar's bottom-right corner: the contact's safety number changed and was not approved yet.
fn key_badge(cv: &mut Canvas, x: i32, y: i32) {
    cv.rrect(x, y, 14, 12, BG);
    cv.rrect(x + 1, y + 1, 12, 10, WARN);
    cv.fill(x + 6, y + 2, 2, 5, ONMINE);
    cv.fill(x + 6, y + 8, 2, 2, ONMINE);
}

fn media_size(a: &AttInfo) -> (i32, i32) {
    match a.kind {
        Kind::Image | Kind::Sticker => a.thumb.as_ref().map_or((64, 68), |t| (t.w as i32, t.h as i32 + 4)),
        Kind::Voice | Kind::Audio => (192, 30),
        Kind::Other => (80, LINE + 4),
    }
}
/// Height of the sender-name line above an incoming group bubble.
fn who_h(m: &Msg) -> i32 { if m.who.is_empty() || m.from_me || m.call { 0 } else { LINE } }
fn bubble_h(c: &Chat, i: usize) -> i32 { c.lines[i].len() as i32 * LINE + 20 + who_h(&c.msgs[i]) + c.msgs[i].att.as_ref().map_or(0, |a| media_size(a).1) }
/// Bubble tag of a disappearing message: time left once the timer runs, else the timer's length.
fn exp_label(m: &Msg, now_ms: u64) -> Option<String> {
    let (s, start) = m.exp?;
    Some(dur(if start == 0 { s as u64 } else { (start + s as u64 * 1000).saturating_sub(now_ms).div_ceil(1000) }))
}
fn wall_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64) }
fn mmss(ms: u32) -> String { format!("{}:{:02}", ms / 60000, ms / 1000 % 60) }

pub struct App<B: Backend> {
    pub be: B,
    pub scr: Scr,
    pub dirty: u8,
    threads: Vec<Thread>,
    sel: usize,
    chat: Option<Chat>,
    kbd: Kbd,
    typing: bool,
    draft: String,
    touch: Option<(i32, i32)>,
    qr: Option<(Vec<Color>, usize)>,
    qr_url: Option<String>,
    /// Top-screen toast (incoming call) and its remaining frames.
    pub toast: Option<(String, u32)>,
    lk: Lk,
    last_input: Instant,
    /// Idle time before auto-lock (from the backend; tests may shorten it).
    pub idle_limit: Option<Duration>,
    /// Voice screen: why the mic could not start.
    rec_err: Option<String>,
    /// Safety-number screen: the 60 digits once computed, and whether the (blocking) computation is due on the next frame.
    safety: Option<String>,
    safety_work: bool,
    /// Last time the open chat was rebuilt for its countdowns.
    cd_last: Instant,
    /// About screen: first visible line.
    about_top: usize,
    /// Account screen: report lines, the confirm step, and which unlink (keep history?) is waiting for its "working" frame.
    acc_lines: Vec<String>, acc_confirm: bool, acc_work: Option<bool>, acc_local: bool,
}

impl<B: Backend> App<B> {
    pub fn new(be: B) -> Self {
        let scr = if be.linked() { Scr::List } else { Scr::Link };
        let threads = be.list_threads();
        let mut a = App { be, scr, dirty: 2, threads, sel: 0, chat: None, kbd: Kbd::default(), typing: false, draft: String::new(), touch: None, qr: None, qr_url: None, toast: None, lk: Lk::new(), last_input: Instant::now(), idle_limit: None, rec_err: None, safety: None, safety_work: false, cd_last: Instant::now(), about_top: 0, acc_lines: vec![], acc_confirm: false, acc_work: None, acc_local: false };
        a.idle_limit = a.be.idle_limit();
        a.refresh_qr();
        a
    }

    /// The link URL changes whenever the provisioning socket is renewed: rebuild the QR when it does.
    fn refresh_qr(&mut self) {
        let u = self.be.link_url();
        if u == self.qr_url { return; }
        self.qr = u.as_ref().and_then(|u| QrCode::with_error_correction_level(u, EcLevel::L).ok()).map(|q| (q.to_colors(), q.width()));
        self.qr_url = u;
        self.dirty = 2;
    }

    fn open_chat(&mut self) {
        let Some(t) = self.threads.get(self.sel) else { return };
        self.be.chat_opened(t.id);
        let msgs = self.be.messages(t.id);
        let lines = msgs.iter().map(|m| if m.text.is_empty() && m.att.is_some() { vec![] } else { wrap(&m.text, BUBBLE_W - 16) }).collect();
        let keep = self.chat.as_ref().filter(|c| c.id == t.id).and_then(|c| c.sel.and_then(|i| c.msgs.get(i)).map(|m| m.ms));
        let sel = keep.and_then(|ms| msgs.iter().position(|m| m.ms == ms && m.att.is_some())).or_else(|| msgs.iter().rposition(|m| m.att.is_some()));
        self.chat = Some(Chat { id: t.id, timer: t.timer, group: t.group, blocked: t.blocked, trust: t.trust, name: t.name.clone(), avatar: t.avatar.clone(), msgs, lines, scroll: 0, sel });
        self.scr = Scr::Chat;
    }
    fn send(&mut self) {
        let Some(c) = &self.chat else { return };
        let text = self.draft.trim().to_string();
        if text.is_empty() { return; }
        if c.blocked { self.typing = false; self.toast = Some(("Contacto bloqueado: desbloquealo en Seguridad para escribirle".into(), TOAST_FRAMES)); return; }
        if c.trust == TrustState::Changed { self.typing = false; self.toast = Some(("Clave de seguridad cambiada: aprueba o verifica antes de enviar".into(), TOAST_FRAMES)); return; }
        self.be.send_text(c.id, &text);
        self.draft.clear();
        self.typing = false;
        self.threads = self.be.list_threads();
        self.open_chat_by_id();
    }
    /// Show the safety-number screen of the open chat; the digits are computed on the next frame (the screen says so meanwhile).
    fn enter_safety(&mut self) {
        if self.chat.as_ref().is_none_or(|c| c.group) { return; }
        self.typing = false;
        self.safety = None;
        self.safety_work = true;
        self.scr = Scr::Safety;
        self.dirty = 2;
    }
    fn update_safety(&mut self, inp: &Input) {
        let Some(id) = self.chat.as_ref().map(|c| c.id) else { self.scr = Scr::List; return };
        if self.safety_work { self.safety = self.be.safety_number(id); self.safety_work = false; self.dirty = 2; return; }
        let trust = self.chat.as_ref().map_or(TrustState::Unverified, |c| c.trust);
        if inp.down.contains(KeyPad::A) || (inp.tdown && inr(R_SAFE_OK, inp.touch)) {
            match trust { TrustState::Changed => self.be.approve_key(id), TrustState::Unverified => self.be.set_verified(id, true), TrustState::Verified => self.be.set_verified(id, false) }
            self.threads = self.be.list_threads();
            self.open_chat_by_id();
            self.scr = Scr::Safety;
            self.dirty = 2;
        }
        if inp.down.contains(KeyPad::X) || (inp.tdown && inr(R_SAFE_BLOCK, inp.touch)) {
            let b = self.chat.as_ref().is_some_and(|c| c.blocked);
            self.be.set_blocked(id, !b);
            self.threads = self.be.list_threads();
            self.open_chat_by_id();
            self.scr = Scr::Safety;
            self.dirty = 2;
        }
        if inp.down.contains(KeyPad::B) || (inp.tdown && inr(R_SAFE_BACK, inp.touch)) { self.safety = None; self.scr = Scr::Chat; self.dirty = 2; }
    }
    const ABOUT_LINES: usize = 11;
    fn update_about(&mut self, inp: &Input) {
        let n = about::body(384).len();
        let max = n.saturating_sub(Self::ABOUT_LINES);
        let (d, t) = (&inp.down, inp.touch);
        if d.contains(KeyPad::DPAD_DOWN) || (inp.tdown && inr(R_ABOUT_DN, t)) { self.about_top = (self.about_top + 3).min(max); }
        if d.contains(KeyPad::DPAD_UP) || (inp.tdown && inr(R_ABOUT_UP, t)) { self.about_top = self.about_top.saturating_sub(3); }
        if d.contains(KeyPad::R) { self.about_top = (self.about_top + Self::ABOUT_LINES).min(max); }
        if d.contains(KeyPad::L) { self.about_top = self.about_top.saturating_sub(Self::ABOUT_LINES); }
        if d.contains(KeyPad::B) || (inp.tdown && inr(R_ABOUT_BACK, t)) { self.scr = Scr::List; }
        self.dirty = 2;
    }
    fn update_account(&mut self, inp: &Input) {
        let d = &inp.down;
        self.dirty = 2;
        if let Some(keep) = self.acc_work.take() { // the frame saying "Desvinculando..." has been drawn
            match self.be.unlink(keep, self.acc_local) {
                Ok(()) => { self.be.att_stop(); self.be.voice_cancel(); self.drop_ui(); self.toast = Some(("Desvinculado. Desbloquea para vincular de nuevo (QR)".into(), TOAST_FRAMES)); }
                Err(e) => { self.acc_confirm = false; self.toast = Some((format!("No se pudo desvincular: {e}. Y = solo borrar aqui"), TOAST_FRAMES)); }
            }
            return;
        }
        if self.acc_confirm {
            if d.contains(KeyPad::A) { self.acc_work = Some(false); } // unlink and wipe everything
            else if d.contains(KeyPad::X) { self.acc_work = Some(true); } // unlink, keep chats and photos
            else if d.contains(KeyPad::Y) { self.acc_local = !self.acc_local; } // no call to Signal: the phone already removed this device
            else if d.contains(KeyPad::B) { self.acc_confirm = false; }
        } else if d.contains(KeyPad::X) { self.acc_confirm = true; }
        else if d.contains(KeyPad::B) { self.scr = Scr::List; }
    }
    fn draw_account(&self, top: &mut Canvas, bot: &mut Canvas) {
        top.clear(BG);
        top.fill(0, 0, 400, 22, PANEL);
        top.blit(4, 2, 18, 18, LOGO); top.text(26, 3, "Cuenta y almacenamiento", ACC);
        for (i, l) in self.acc_lines.iter().enumerate() { top.text_fit(8, 30 + i as i32 * (LINE + 4), l, 384, FG); }
        bot.clear(BG);
        if self.acc_work.is_some() { bot.text_c(160, 100, "Desvinculando...", WARN); return; }
        let msg = if self.acc_confirm { "Esto quita la consola de tu cuenta de Signal." } else { "Desvincular quita esta consola de tu cuenta." };
        for (i, l) in wrap(msg, 300).iter().enumerate() { bot.text(10, 10 + i as i32 * LINE, l, WARN); }
        let btns: &[&str] = if self.acc_confirm { &["A: desvincular y borrar todo", "X: desvincular, guardar chats", if self.acc_local { "Y: SOLO LOCAL (activado)" } else { "Y: solo borrar aqui (sin avisar)" }, "B: cancelar"] } else { &["X: desvincular...", "B: atras"] };
        for (i, l) in btns.iter().enumerate() { bot.text(10, 70 + i as i32 * (LINE + 8), l, FG); }
    }
    fn draw_about(&self, top: &mut Canvas, bot: &mut Canvas) {
        top.clear(BG);
        top.fill(0, 0, 400, 22, PANEL);
        top.blit(4, 2, 18, 18, LOGO); top.text(26, 3, &about::title(), ACC);
        let lines = about::body(384);
        for (i, l) in lines.iter().skip(self.about_top).take(Self::ABOUT_LINES).enumerate() { top.text(8, 28 + i as i32 * LINE, l, if self.about_top + i < 3 { WARN } else { FG }); }
        let (a, b) = (self.about_top + 1, (self.about_top + Self::ABOUT_LINES).min(lines.len()));
        top.text(300, 3, &format!("{a}-{b}/{}", lines.len()), DIM);
        bot.clear(BG);
        for (rc, l) in [(R_ABOUT_UP, "Subir"), (R_ABOUT_DN, "Bajar"), (R_ABOUT_BACK, "Atras (B)")] {
            bot.rrect(rc.0, rc.1, rc.2, rc.3, if inr(rc, self.touch) { SEL } else { THEIRS });
            bot.text_c(rc.0 + rc.2 / 2, rc.1 + (rc.3 - LINE) / 2, l, FG);
        }
        for (i, l) in wrap("D-pad / L / R: desplazar. Licencia AGPL-3.0-or-later; la fuente esta en la URL de arriba.", 300).iter().enumerate() { bot.text(10, 108 + i as i32 * LINE, l, DIM); }
    }
    fn open_chat_by_id(&mut self) {
        let Some(id) = self.chat.as_ref().map(|c| c.id) else { return };
        if let Some(i) = self.threads.iter().position(|t| t.id == id) { self.sel = i; }
        self.open_chat();
    }
    fn total_h(c: &Chat) -> i32 { (0..c.msgs.len()).map(|i| bubble_h(c, i) + 6).sum() }
    fn scroll_by(&mut self, d: i32) {
        if let Some(c) = &mut self.chat { c.scroll = (c.scroll + d).clamp(0, (Self::total_h(c) - 214).max(0)); }
    }

    /// Select the previous attachment message (wrapping) and scroll it into view.
    fn cycle_att(&mut self) {
        let Some(c) = &mut self.chat else { return };
        let idx: Vec<usize> = (0..c.msgs.len()).filter(|&i| c.msgs[i].att.is_some()).collect();
        if idx.is_empty() { return; }
        c.sel = Some(match c.sel.and_then(|s| idx.iter().position(|&i| i == s)) { Some(0) | None => *idx.last().unwrap(), Some(k) => idx[k - 1] });
        self.show_sel();
    }
    /// D-pad left/right: move the selection over EVERY message (Y still jumps between attachments only).
    fn step_sel(&mut self, back: bool) {
        let Some(c) = &mut self.chat else { return };
        if c.msgs.is_empty() { return; }
        let last = c.msgs.len() - 1;
        c.sel = Some(match c.sel { None => last, Some(i) => if back { i.saturating_sub(1) } else { (i + 1).min(last) } });
        self.show_sel();
    }
    fn show_sel(&mut self) {
        let Some(c) = &mut self.chat else { return };
        let Some(i) = c.sel else { return };
        let after: i32 = (i + 1..c.msgs.len()).map(|j| bubble_h(c, j) + 6).sum();
        let h = bubble_h(c, i);
        c.scroll = c.scroll.clamp(after + h - 212, after).max(0);
    }
    fn open_sel(&mut self) {
        let Some(c) = &self.chat else { return };
        let Some(m) = c.sel.and_then(|i| c.msgs.get(i)) else { return };
        if m.att.is_none() { // a text message: copy it into the draft to edit or resend it
            if !c.blocked && c.trust != TrustState::Changed && !m.text.is_empty() { self.draft = m.text.clone(); self.typing = true; }
            return;
        }
        let (id, ms) = (c.id, m.ms);
        if matches!(self.be.att_status(), AttStatus::Audio { ts, .. } if ts == ms) { self.be.att_toggle(); } else { self.be.att_open(id, ms); }
    }

    /// (working, message) of the passphrase screen, for the scripted sim run.
    pub fn safety_ready(&self) -> bool { self.scr == Scr::Safety && self.safety.is_some() }
    pub fn thread_count(&self) -> usize { self.threads.len() }
    pub fn chat_open(&self) -> bool { self.chat.is_some() }
    pub fn lock_info(&self) -> (bool, &str) { (self.lk.work, &self.lk.msg) }

    /// Drop everything decrypted that the UI holds, then ask the backend to wipe the key.
    pub fn lock_now(&mut self) {
        if self.be.lock_state() != LockState::Open { return; }
        self.be.att_stop();
        self.be.voice_cancel();
        self.be.lock();
        self.drop_ui();
    }
    /// Forget everything decrypted that the UI holds (the backend is already locked).
    fn drop_ui(&mut self) {
        self.chat = None;
        self.threads.clear();
        self.draft.zeroize();
        self.typing = false;
        self.toast = None;
        self.qr = None;
        self.qr_url = None;
        self.scr = Scr::List;
        self.sel = 0;
        self.lk = Lk::new();
        self.last_input = Instant::now();
        self.dirty = 2;
    }

    fn after_unlock(&mut self) {
        self.lk = Lk::new();
        self.last_input = Instant::now();
        self.scr = if self.be.linked() { Scr::List } else { Scr::Link };
        self.threads = self.be.list_threads();
        self.refresh_qr();
        self.dirty = 2;
    }

    /// One frame of the passphrase screens (unlock / first-run setup / migration).
    fn update_lock(&mut self, inp: &Input, st: LockState) {
        if self.lk.work {
            // the "working" frame has been drawn; now the blocking Argon2id step
            let r = if st == LockState::Unlock { self.be.unlock(&self.lk.pass) } else { self.be.set_pass(&self.lk.pass) };
            self.lk.work = false;
            self.lk.pass.zeroize();
            self.lk.first.zeroize();
            self.lk.stage = LStage::Entry;
            match r { Ok(()) => self.after_unlock(), Err(m) => self.lk.msg = m }
            self.dirty = 2;
            return;
        }
        let w = self.be.lock_wait();
        if w != self.lk.shown_wait { self.lk.shown_wait = w; self.dirty = 2; }
        self.lk.kbd.enter = match (st, self.lk.stage) { (LockState::Unlock, _) => "Entrar", (_, LStage::Entry) => "Siguiente", _ => "Crear" };
        if !matches!(self.lk.kbd.handle(inp, &mut self.lk.pass), KbdEv::Send) { return; }
        self.lk.msg.clear();
        let n = self.lk.pass.chars().count();
        if st == LockState::Unlock {
            if n == 0 { return; }
            if w > 0 { self.lk.msg = format!("Espera {w} s"); self.lk.pass.zeroize(); } else { self.lk.work = true; }
        } else if self.lk.stage == LStage::Entry {
            if n < tresigma_core::crypt::MIN_PASS { self.lk.msg = format!("Minimo {} caracteres", tresigma_core::crypt::MIN_PASS); return; }
            self.lk.first.push_str(&self.lk.pass);
            self.lk.pass.zeroize();
            self.lk.stage = LStage::Confirm;
        } else if *self.lk.pass != *self.lk.first {
            self.lk.msg = "No coinciden. Empieza de nuevo".into();
            self.lk.pass.zeroize();
            self.lk.first.zeroize();
            self.lk.stage = LStage::Entry;
        } else {
            self.lk.work = true;
        }
        self.dirty = 2;
    }

    /// Returns false when the app should exit.
    pub fn update(&mut self, inp: &Input) -> bool {
        if inp.down.contains(KeyPad::START) { return false; }
        if inp.any() { self.dirty = 2; self.last_input = Instant::now(); }
        let st = self.be.lock_state();
        let asleep = SLEEP.swap(false, Ordering::SeqCst);
        if st == LockState::Open && self.be.linked() && (asleep || self.idle_limit.is_some_and(|l| self.last_input.elapsed() > l)) { self.lock_now(); }
        let st = self.be.lock_state();
        if st != LockState::Open { self.update_lock(inp, st); return true; }
        self.touch = inp.touch;
        self.be.ui_busy(self.last_input.elapsed() < Duration::from_millis(700));
        if let Some(t) = self.be.take_toast() { self.toast = Some((t, TOAST_FRAMES)); self.dirty = 2; }
        if let Some((_, n)) = &mut self.toast { *n -= 1; if *n == 0 { self.toast = None; self.dirty = 2; } }
        if self.be.tick() {
            self.dirty = 2;
            self.threads = self.be.list_threads();
            if self.scr == Scr::Chat { let s = self.chat.as_ref().map_or(0, |c| c.scroll); self.open_chat_by_id(); if let Some(c) = &mut self.chat { c.scroll = s; } }
        }
        // countdowns on the bubbles: rebuild the open chat every few seconds (this also hides a message the moment it expires)
        if self.scr == Scr::Chat && !self.typing && self.cd_last.elapsed() > Duration::from_secs(5) && self.chat.as_ref().is_some_and(|c| c.timer > 0 || c.msgs.iter().any(|m| m.exp.is_some())) {
            self.cd_last = Instant::now();
            let s = self.chat.as_ref().map_or(0, |c| c.scroll);
            self.threads = self.be.list_threads();
            self.open_chat_by_id();
            if let Some(c) = &mut self.chat { c.scroll = s; }
            self.dirty = 2;
        }
        if self.scr == Scr::Chat && matches!(self.be.att_status(), AttStatus::Image(_)) { self.scr = Scr::Viewer; self.typing = false; self.dirty = 2; }
        if self.scr == Scr::Link { self.refresh_qr(); }
        if self.scr == Scr::Link && self.be.linked() { self.last_input = Instant::now(); self.scr = Scr::List; self.qr = None; self.qr_url = None; self.threads = self.be.list_threads(); self.dirty = 2; }
        let n = self.threads.len();
        match self.scr {
            Scr::Link => {}
            Scr::Viewer => {
                if inp.down.contains(KeyPad::B) || inp.down.contains(KeyPad::A) || inp.tdown { self.be.att_stop(); self.scr = Scr::Chat; self.dirty = 2; }
            }
            Scr::List => {
                let d = &inp.down;
                if d.contains(KeyPad::DPAD_DOWN) { self.sel = (self.sel + 1).min(n.saturating_sub(1)); }
                if d.contains(KeyPad::DPAD_UP) { self.sel = self.sel.saturating_sub(1); }
                if d.contains(KeyPad::R) { self.sel = (self.sel + BOT_ROWS).min(n.saturating_sub(1)); }
                if d.contains(KeyPad::L) { self.sel = self.sel.saturating_sub(BOT_ROWS); }
                if inp.tdown {
                    if inr(R_DN, inp.touch) { self.sel = (self.sel + 1).min(n.saturating_sub(1)); }
                    else if inr(R_UP, inp.touch) { self.sel = self.sel.saturating_sub(1); }
                    else if let Some((x, y)) = inp.touch {
                        let i = self.bfirst() + (y / LIST_ROW) as usize;
                        if x < 288 && i < n { self.sel = i; self.open_chat(); }
                    }
                }
                if d.contains(KeyPad::A) { self.open_chat(); }
                if d.contains(KeyPad::SELECT) { self.about_top = 0; self.scr = Scr::About; self.dirty = 2; }
                if d.contains(KeyPad::Y) { self.acc_lines = self.be.storage_report(); self.acc_confirm = false; self.scr = Scr::Account; self.dirty = 2; }
            }
            Scr::Rec => self.update_rec(inp),
            Scr::Safety => self.update_safety(inp),
            Scr::About => self.update_about(inp),
            Scr::Account => self.update_account(inp),
            Scr::Chat if self.typing => {
                match self.kbd.handle(inp, &mut self.draft) { KbdEv::Send => self.send(), KbdEv::Close => self.typing = false, KbdEv::None => {} }
            }
            Scr::Chat => {
                let (h, d, t) = (&inp.held, &inp.down, inp.touch);
                if h.contains(KeyPad::DPAD_UP) { self.scroll_by(8); }
                if h.contains(KeyPad::DPAD_DOWN) { self.scroll_by(-8); }
                if d.contains(KeyPad::L) { self.scroll_by(180); }
                if d.contains(KeyPad::R) { self.scroll_by(-180); }
                if d.contains(KeyPad::X) || (inp.tdown && inr(R_ATT, t)) { self.open_sel(); }
                if d.contains(KeyPad::Y) || (inp.tdown && inr(R_NXT, t)) { self.cycle_att(); }
                if d.contains(KeyPad::DPAD_LEFT) { self.step_sel(true); }
                if d.contains(KeyPad::DPAD_RIGHT) { self.step_sel(false); }
                let nv = self.chat.as_ref().is_some_and(|c| c.group); // voice notes are 1:1 only
                if !nv && (d.contains(KeyPad::SELECT) || (inp.tdown && inr(R_REC, t))) { self.enter_rec(); }
                let changed = self.chat.as_ref().is_some_and(|c| c.trust == TrustState::Changed);
                if (d.contains(KeyPad::A) || (inp.tdown && (inr(R_WRITE, t) || inr(R_DRAFT, t)))) { if changed || self.chat.as_ref().is_some_and(|c| c.blocked) { self.enter_safety(); } else { self.typing = true; } }
                if inp.tdown && inr(R_SEND, t) {
                    if changed { // "Aprobar": accept the new key and go on
                        if let Some(id) = self.chat.as_ref().map(|c| c.id) { self.be.approve_key(id); self.threads = self.be.list_threads(); self.open_chat_by_id(); }
                    } else { self.send(); }
                }
                if inp.tdown && inr(R_SEC, t) { self.enter_safety(); }
                if d.contains(KeyPad::B) || (inp.tdown && inr(R_BACK, t)) { self.be.att_stop(); self.scr = Scr::List; self.chat = None; self.draft.clear(); }
            }
        }
        true
    }

    fn tfirst(&self) -> usize { self.sel.saturating_sub(TOP_ROWS - 1) }
    fn bfirst(&self) -> usize { self.sel.saturating_sub(BOT_ROWS - 1) }

    /// Padlock icon + title/explanation on the top screen; masked keyboard (or a "working" note) on the bottom one.
    fn draw_lock(&self, top: &mut Canvas, bot: &mut Canvas, st: LockState) {
        top.clear(BG);
        top.fill(0, 0, 400, 22, PANEL);
        top.blit(4, 2, 18, 18, LOGO); top.text(26, 3, "tresigma", ACC);
        let (x, y) = (176, 30);
        top.fill(x + 8, y, 32, 4, DIM);
        top.fill(x + 8, y, 4, 24, DIM);
        top.fill(x + 36, y, 4, 24, DIM);
        top.rrect(x, y + 22, 48, 36, MINE);
        top.fill(x + 21, y + 33, 6, 14, ONMINE);
        let (title, body) = match (st, self.lk.stage) {
            (LockState::Unlock | LockState::Open, _) => ("Bloqueado", "Escribe tu contraseña para abrir tus mensajes."),
            (LockState::Setup { migrate: true }, LStage::Entry) => ("Cifrar datos existentes", "Hay datos sin cifrar en la SD. Elige una contraseña para cifrarlos (minimo 8 caracteres). No se puede recuperar si la pierdes."),
            (LockState::Setup { .. }, LStage::Entry) => ("Elige una contraseña", "Cifra tus claves y mensajes en la SD (minimo 8 caracteres). No se puede recuperar si la pierdes."),
            (LockState::Setup { .. }, LStage::Confirm) => ("Repite la contraseña", "Escribela otra vez para confirmar."),
        };
        top.text_c(200, 98, title, FG);
        for (i, l) in wrap(body, 360).iter().enumerate() { top.text_c(200, 122 + i as i32 * LINE, l, DIM); }
        let (msg, col) = if self.lk.work { ("Derivando clave (Argon2id)...".to_string(), ACC) }
            else if self.lk.shown_wait > 0 { (format!("Espera {} s antes de reintentar", self.lk.shown_wait), WARN) }
            else { (self.lk.msg.clone(), WARN) };
        top.text_c(200, 190, &msg, col);
        top.text(8, 216, "START: salir", DIM);
        if self.lk.work { bot.clear(BG); bot.text_c(160, 110, "Trabajando...", FG); } else { self.lk.kbd.draw(bot, &self.lk.pass); }
    }

    pub fn draw(&self, top: &mut Canvas, bot: &mut Canvas) {
        let st = self.be.lock_state();
        if st != LockState::Open { return self.draw_lock(top, bot, st); }
        match self.scr {
            Scr::Link => self.draw_link(top, bot),
            Scr::List => self.draw_list(top, bot),
            Scr::Viewer => self.draw_viewer(top, bot),
            Scr::Rec => self.draw_rec(top, bot),
            Scr::Safety => self.draw_safety(top, bot),
            Scr::About => self.draw_about(top, bot),
            Scr::Account => self.draw_account(top, bot),
            Scr::Chat => { self.draw_chat(top); if self.typing { self.kbd.draw(bot, &self.draft) } else { self.draw_chat_bottom(bot) } }
        }
        if let (Some((t, _)), false) = (&self.toast, self.scr == Scr::Link) { Self::draw_toast(top, t); }
    }

    /// Modal banner over the top screen: phone glyph-less, accent bar on the left, wrapped text.
    fn draw_toast(top: &mut Canvas, text: &str) {
        let lines = wrap(text, 330);
        let h = lines.len() as i32 * LINE + 16;
        let y = 70;
        top.set_clip(0, 240);
        top.rrect(20, y - 3, 360, h + 6, ACC);
        top.rrect(22, y - 1, 356, h + 2, PANEL);
        top.fill(26, y + 3, 4, h - 6, ACC);
        for (i, l) in lines.iter().enumerate() { top.text(40, y + 8 + i as i32 * LINE, l, FG); }
    }

    fn draw_link(&self, top: &mut Canvas, bot: &mut Canvas) {
        top.clear([255, 255, 255]);
        if let Some((cols, n)) = &self.qr {
            let scale = (232 / *n as i32).max(1);
            let (ox, oy) = ((400 - *n as i32 * scale) / 2, (240 - *n as i32 * scale) / 2);
            for (i, c) in cols.iter().enumerate().filter(|(_, c)| **c == Color::Dark) {
                let _ = c;
                top.fill(ox + (i % n) as i32 * scale, oy + (i / n) as i32 * scale, scale, scale, [0, 0, 0]);
            }
        }
        bot.clear(BG);
        bot.text(8, 8, "Vincular dispositivo", FG);
        bot.fill(8, 28, 304, 1, DIM);
        let s = format!("Signal > Ajustes > Dispositivos vinculados > Vincular. Escanea el QR de la pantalla superior.\n\n{}", self.be.status());
        for (i, l) in wrap(&s, 304).iter().enumerate() { bot.text(8, 36 + i as i32 * LINE, l, if i < 4 { DIM } else { FG }); }
        bot.text(8, 216, "START: salir", DIM);
    }

    fn draw_list(&self, top: &mut Canvas, bot: &mut Canvas) {
        top.clear(BG);
        top.fill(0, 0, 400, 22, PANEL);
        top.blit(4, 2, 18, 18, LOGO); top.text(26, 3, "tresigma", ACC);
        if let Some((name, img)) = self.be.me() { top.avatar(26 + Canvas::width("tresigma") + 8, 2, 18, img.as_deref(), &name); }
        let st = self.be.status();
        let w = Canvas::width(&st).min(250);
        top.text_fit(392 - w, 3, &st, 250, DIM);
        let first = self.tfirst();
        for (k, t) in self.threads.iter().enumerate().skip(first).take(TOP_ROWS) {
            let y = 24 + (k - first) as i32 * TOP_ROW;
            if k == self.sel { top.rrect(2, y, 396, TOP_ROW - 2, SEL); }
            top.avatar(6, y + 1, 22, t.avatar.as_deref(), &t.name);
            if t.group { group_badge(top, 20, y + 14); } else if t.trust == TrustState::Changed { key_badge(top, 20, y + 14); }
            top.text_fit(34, y + 4, &t.name, 106, FG);
            top.text_fit(146, y + 4, &t.last, 190, if k == self.sel { FG } else { DIM });
            if t.blocked { top.text(344, y + 4, "bloq.", WARN); } else { top.text(344, y + 4, &hhmm(t.ts), if k == self.sel { FG } else { DIM }); }
            if t.unread > 0 { top.rrect(380, y + 5, 16, 16, OKC); top.text_c(388, y + 5, &t.unread.to_string(), BG); }
        }
        top.fill(0, 184, 400, 1, DIM);
        let hint = "Y: cuenta/desvincular  SELECT: acerca de"; // also with no chats yet
        top.text(392 - Canvas::width(hint), 188, hint, DIM);
        if let Some(t) = self.threads.get(self.sel) {
            top.text_fit(8, 188, &t.name, 90, ACC);
            for (i, l) in wrap(&t.last, 384).iter().take(2).enumerate() { top.text(8, 205 + i as i32 * LINE, l, FG); }
        }

        bot.clear(BG);
        let first = self.bfirst();
        for (k, t) in self.threads.iter().enumerate().skip(first).take(BOT_ROWS) {
            let y = (k - first) as i32 * LIST_ROW;
            let pressed = inr((0, y, 288, LIST_ROW), self.touch);
            bot.rrect(2, y + 2, 284, LIST_ROW - 4, if pressed { SEL } else if k == self.sel { ROWSEL } else { PANEL });
            bot.avatar(8, y + 11, 24, t.avatar.as_deref(), &t.name);
            if t.group { group_badge(bot, 22, y + 25); } else if t.trust == TrustState::Changed { key_badge(bot, 22, y + 25); }
            bot.text_fit(40, y + 6, &t.name, 170, FG);
            bot.text_fit(40, y + 24, &t.last, 196, DIM);
            bot.text(236, y + 6, &hhmm(t.ts), DIM);
            if t.unread > 0 { bot.rrect(260, y + 22, 20, 18, OKC); bot.text_c(270, y + 23, &t.unread.to_string(), BG); }
        }
        for (r, up) in [(R_UP, true), (R_DN, false)] {
            bot.rrect(r.0 + 2, r.1 + 2, r.2 - 4, r.3 - 4, if inr(r, self.touch) { SEL } else { THEIRS });
            bot.tri(r.0 + r.2 / 2, r.1 + r.3 / 2, up, FG);
        }
    }

    fn draw_chat(&self, top: &mut Canvas) {
        top.clear(BG);
        let Some(c) = &self.chat else { return };
        top.set_clip(22, 240);
        let mut bottom = 236 + c.scroll;
        let st = self.be.att_status();
        let now = wall_ms();
        for (i, (m, lines)) in c.msgs.iter().zip(&c.lines).enumerate().rev() {
            let h = bubble_h(c, i);
            let y = bottom - h;
            bottom = y - 6;
            if y + h < 22 { break; }
            if y >= 240 { continue; }
            if m.call {
                let t = format!("{} {}", m.text, hhmm(m.ts));
                let w = Canvas::width(&t) + 20;
                let x = (400 - w) / 2;
                top.rrect(x, y + 2, w, h - 4, PANEL);
                top.text(x + 10, y + (h - LINE) / 2, &t, if m.text.contains("perdida") || m.text.contains("rechazada") { WARN } else { DIM });
                continue;
            }
            let el = exp_label(m, now);
            let tw = Canvas::width(&hhmm(m.ts)) + if m.from_me && m.state > 0 { 16 } else { 0 } + el.as_ref().map_or(0, |l| Canvas::width(l) + 18); // + room for the ticks and the countdown
            let mw = m.att.as_ref().map_or(0, |a| media_size(a).0);
            let wh = who_h(m);
            let w = lines.iter().map(|l| Canvas::width(l)).max().unwrap_or(0).max(tw).max(mw).max(if wh > 0 { Canvas::width(&m.who).min(BUBBLE_W - 16) } else { 0 }) + 16;
            let x = if m.from_me { 400 - 14 - w } else { 8 };
            if c.sel == Some(i) { top.rrect(x - 4, y - 4, w + 8, h + 8, FG); top.rrect(x - 2, y - 2, w + 4, h + 4, ACC); } // 4 px two-tone ring: unmistakable on any bubble
            top.rrect(x, y, w, h, if m.from_me { MINE } else { THEIRS });
            let tc = if m.from_me { ONMINE } else { FG };
            let mh = m.att.as_ref().map_or(0, |a| media_size(a).1);
            if wh > 0 { top.text_fit(x + 8, y + 3, &m.who, BUBBLE_W - 16, initial_color(&m.who)); }
            if let Some(a) = &m.att { Self::draw_media(top, x + 8, y + 3 + wh, a, m.ms, &st, m.from_me); }
            for (i, l) in lines.iter().enumerate() { top.text(x + 8, y + 3 + wh + mh + i as i32 * LINE, l, tc); }
            let tm = hhmm(m.ts);
            let tx = x + w - 8 - Canvas::width(&tm);
            top.text(tx, y + h - 17, &tm, if m.from_me { [0x45, 0x47, 0x5a] } else { DIM });
            if let Some(l) = &el { let c = if m.from_me { [0x45, 0x47, 0x5a] } else { DIM }; top.clock(x + 8, y + h - 16, c); top.text(x + 20, y + h - 17, l, c); }
            if m.from_me && m.state > 0 { top.ticks(tx - 4 - if m.state >= 2 { 11 } else { 7 }, y + h - 14, m.state, if m.state >= 3 { READ_TICK } else { [0x45, 0x47, 0x5a] }); }
        }
        let tot = Self::total_h(c);
        if tot > 214 { // scrollbar
            let (bh, span) = (30.max(214 * 214 / tot), 214);
            let by = 22 + (span - bh) - (span - bh) * c.scroll / (tot - 214).max(1);
            top.fill(397, by, 3, bh, DIM);
        }
        top.set_clip(0, 240);
        top.fill(0, 0, 400, 22, PANEL);
        top.avatar(6, 2, 18, c.avatar.as_deref(), &c.name);
        top.text(30, 3, &c.name, FG);
        if c.trust == TrustState::Verified { top.text(30 + Canvas::width(&c.name) + 8, 3, "verificado", OKC); }
        let (hdr, col) = match &st {
            AttStatus::Busy(s) => (s.clone(), ACC),
            AttStatus::Err(s) => (s.clone(), [0xf3, 0x8b, 0xa8]),
            AttStatus::Audio { pos_ms, paused, .. } => (format!("{} {}", if *paused { "Pausa" } else { "Reproduciendo" }, mmss(*pos_ms)), OKC),
            _ if c.timer > 0 => (format!("   {} - {} msgs", dur(c.timer as u64), c.msgs.len()), DIM),
            _ => (format!("{} msgs", c.msgs.len()), DIM),
        };
        top.text_fit(392 - Canvas::width(&hdr).min(280), 3, &hdr, 280, col);
        if c.timer > 0 && matches!(st, AttStatus::Idle | AttStatus::Image(_)) { top.clock(392 - Canvas::width(&hdr).min(280) + 4, 4, ACC); }
        if c.trust == TrustState::Changed {
            top.fill(0, 22, 400, 22, PANEL);
            top.fill(0, 43, 400, 1, WARN);
            key_badge(top, 6, 26);
            top.text(26, 26, "Clave de seguridad cambiada", WARN);
            top.text_fit(238, 26, "sin aprobar", 156, DIM);
        }
    }

    /// Safety number: 60 digits as 12 groups of 5 (Signal's layout), what to compare them with, and the current state.
    fn draw_safety(&self, top: &mut Canvas, bot: &mut Canvas) {
        let Some(c) = &self.chat else { return };
        top.clear(BG);
        top.fill(0, 0, 400, 22, PANEL);
        top.text(8, 3, "Numero de seguridad", ACC);
        top.text_fit(392 - Canvas::width(&c.name).min(180), 3, &c.name, 180, FG);
        match &self.safety {
            Some(n) if n.len() == 60 => for (i, g) in n.as_bytes().chunks(5).enumerate() {
                top.text_c(55 + (i % 4) as i32 * 96, 34 + (i / 4) as i32 * 30, std::str::from_utf8(g).unwrap_or(""), FG);
            },
            Some(_) => top.text_c(200, 70, "No disponible", WARN),
            None => top.text_c(200, 70, if self.safety_work { "Calculando..." } else { "No disponible" }, DIM),
        }
        let (state, col) = match c.trust { TrustState::Changed => ("La clave de este contacto cambio y NO esta aprobada.", WARN), TrustState::Verified => ("Verificado.", OKC), TrustState::Unverified => ("Sin verificar.", DIM) };
        top.text(8, 132, state, col);
        let help = "Compara estos 60 digitos con los que muestra el movil de tu contacto (Signal: perfil del chat > Ver numero de seguridad). Si coinciden, nadie esta interceptando la conversacion.";
        for (i, l) in wrap(help, 384).iter().enumerate() { top.text(8, 154 + i as i32 * LINE, l, DIM); }
        bot.clear(BG);
        let (lab, col) = match c.trust { TrustState::Changed => ("Aprobar clave nueva (A)", WARN), TrustState::Unverified => ("Marcar como verificado (A)", OKC), TrustState::Verified => ("Quitar verificacion (A)", FG) };
        let (blab, bcol) = if c.blocked { ("Desbloquear contacto (X)", OKC) } else { ("Bloquear contacto (X)", WARN) };
        for (rc, l, cl) in [(R_SAFE_OK, lab, col), (R_SAFE_BLOCK, blab, bcol), (R_SAFE_BACK, "Atras (B)", FG)] {
            bot.rrect(rc.0, rc.1, rc.2, rc.3, if inr(rc, self.touch) { SEL } else { THEIRS });
            bot.text_c(rc.0 + rc.2 / 2, rc.1 + (rc.3 - LINE) / 2, l, cl);
        }
        if c.blocked { for (i, l) in wrap("Bloqueado: se descartan sus mensajes (sin avisos ni recibos) y no se le envia nada. El bloqueo es solo de este dispositivo.", 300).iter().enumerate() { bot.text(10, 84 + i as i32 * LINE, l, WARN); } }
        else if c.trust == TrustState::Changed { for (i, l) in wrap("Hasta que apruebes la clave nueva no se envia nada a este contacto.", 300).iter().enumerate() { bot.text(10, 96 + i as i32 * LINE, l, DIM); } }
    }

    /// Media row of a bubble at (x, y): thumbnail/placeholder for images, play button + waveform + duration for voice notes.
    fn draw_media(cv: &mut Canvas, x: i32, y: i32, a: &AttInfo, ms: u64, st: &AttStatus, mine: bool) {
        let ink = if mine { ONMINE } else { FG };
        match a.kind {
            Kind::Image | Kind::Sticker => match &a.thumb {
                Some(t) => { cv.blit(x, y, t.w as i32, t.h as i32, &t.data); }
                None if a.blur.is_some() => {
                    let b = a.blur.as_ref().unwrap();
                    cv.blit(x, y, b.w as i32, b.h as i32, &b.data);
                    if !a.pending { cv.text_c(x + 32, y + 24, "Abrir X", FG); }
                }
                None => {
                    cv.fill(x, y, 64, 64, PANEL);
                    cv.text_c(x + 32, y + 14, if a.kind == Kind::Sticker { "Sticker" } else { "Foto" }, FG);
                    // a preview is on its way, or the photo is over the auto-fetch budget (open it with X)
                    cv.text_c(x + 32, y + 34, if a.pending { "..." } else { "Abrir X" }, DIM);
                }
            },
            Kind::Voice | Kind::Audio => {
                let playing = match st { AttStatus::Audio { ts, paused, pos_ms } if *ts == ms => Some((*paused, *pos_ms)), _ => None };
                cv.rrect(x, y, 26, 26, ink);
                let bg = if mine { MINE } else { THEIRS };
                if matches!(playing, Some((false, _))) { cv.fill(x + 8, y + 7, 3, 12, bg); cv.fill(x + 15, y + 7, 3, 12, bg); }
                else { for col in 0..8 { let hh = 12 - col * 12 / 8; cv.fill(x + 9 + col, y + 13 - hh / 2, 1, hh, bg); } }
                let n = a.bars.len().max(1);
                let frac = playing.map_or(0.0, |(_, p)| if a.dur_ms > 0 { (p as f32 / a.dur_ms as f32).min(1.0) } else { 0.0 });
                for i in 0..40usize {
                    let v = if a.bars.is_empty() { 60 } else { a.bars[i * n / 40] } as i32;
                    let hh = 3 + v * 20 / 255;
                    let col = if (i as f32 + 0.5) / 40.0 <= frac { ACC } else { ink };
                    cv.fill(x + 30 + i as i32 * 3, y + 13 - hh / 2, 2, hh, col);
                }
                cv.text(x + 154, y + 5, &mmss(playing.map_or(a.dur_ms, |p| p.1)), ink);
            }
            Kind::Other => { cv.text(x, y, "[Adjunto]", ink); }
        }
    }

    fn draw_viewer(&self, top: &mut Canvas, bot: &mut Canvas) {
        top.clear([0, 0, 0]);
        if let AttStatus::Image(i) = self.be.att_status() { top.blit((400 - i.w as i32) / 2, (240 - i.h as i32) / 2, i.w as i32, i.h as i32, &i.data); }
        bot.clear(BG);
        bot.text_c(160, 100, "B / toque: cerrar", FG);
    }

    fn draw_chat_bottom(&self, bot: &mut Canvas) {
        bot.clear(BG);
        let r = R_DRAFT;
        bot.rrect(r.0, r.1, r.2, r.3, PANEL);
        let nv = self.chat.as_ref().is_some_and(|c| c.group);
        if self.draft.is_empty() { bot.text(12, 12, "Toca para escribir...", DIM); }
        let lines = wrap(&self.draft, 296);
        for (i, l) in lines.iter().skip(lines.len().saturating_sub(4)).enumerate() { bot.text(12, 10 + i as i32 * LINE, l, FG); }
        let changed = self.chat.as_ref().is_some_and(|c| c.trust == TrustState::Changed);
        let blocked = self.chat.as_ref().is_some_and(|c| c.blocked);
        if blocked {
            bot.rrect(r.0, r.1, r.2, r.3, PANEL);
            for (i, l) in wrap("Contacto bloqueado: no recibes ni envias mensajes. Desbloquealo en Seguridad.", 296).iter().enumerate() { bot.text(12, 10 + i as i32 * LINE, l, WARN); }
        } else if changed {
            bot.rrect(r.0, r.1, r.2, r.3, PANEL);
            for (i, l) in wrap("La clave de seguridad de este contacto cambio. Aprueba o verifica el numero antes de enviar.", 296).iter().enumerate() { bot.text(12, 10 + i as i32 * LINE, l, WARN); }
        }
        let ok = !changed && !blocked && !self.draft.trim().is_empty();
        let has_att = self.chat.as_ref().is_some_and(|c| c.sel.is_some());
        let ad = if has_att { FG } else { DIM };
        for (rc, lab, col) in [(R_SEND, if changed { "Aprobar" } else { "Enviar" }, if changed { WARN } else if ok { OKC } else { DIM }), (R_WRITE, if changed { "Verificar (A)" } else { "Escribir (A)" }, FG), (R_SEC, "Seguridad", FG), (R_ATT, if self.chat.as_ref().and_then(|c| c.sel.and_then(|i| c.msgs.get(i))).is_some_and(|m| m.att.is_none()) { "Copiar X" } else { "Abrir X" }, ad), (R_NXT, "Otro Y  pad < >", ad), (R_BACK, "Atras (B)", FG), (R_REC, "Voz (SELECT)", if nv { DIM } else { FG })] {
            bot.rrect(rc.0, rc.1, rc.2, rc.3, if inr(rc, self.touch) { SEL } else { THEIRS });
            bot.text_c(rc.0 + rc.2 / 2, rc.1 + (rc.3 - LINE) / 2, lab, col);
        }
    }
}

// ---- 3DS glue ----
pub fn with_canvas<T: ctru::services::gfx::Screen>(s: &std::cell::RefCell<T>, f: impl FnOnce(&mut Canvas)) {
    let mut scr = s.borrow_mut();
    let fb = scr.raw_framebuffer();
    let buf = unsafe { std::slice::from_raw_parts_mut(fb.ptr, fb.width * fb.height * 3) };
    f(&mut Canvas::new(buf, fb.height as i32));
}

/// Poll real input into an `Input`.
pub fn read_input(hid: &mut Hid) -> Input {
    hid.scan_input();
    let (down, held) = (hid.keys_down(), hid.keys_held());
    let t = held.contains(KeyPad::TOUCH).then(|| { let (x, y) = hid.touch_position(); (x as i32, y as i32) });
    Input { down, held, touch: t, tdown: down.contains(KeyPad::TOUCH) }
}

extern "C" { fn gfxFlushBuffers(); fn gfxSwapBuffers(); }
/// Draw `app` for one frame if it is dirty (both buffers are repainted, hence the counter of 2).
pub fn present<B: Backend>(app: &mut App<B>, gfx: &Gfx) {
    if app.dirty > 0 {
        app.dirty -= 1;
        with_canvas(&gfx.top_screen, |t| with_canvas(&gfx.bottom_screen, |b| app.draw(t, b)));
        unsafe { gfxFlushBuffers(); gfxSwapBuffers(); }
    }
}

/// Main loop. Takes over both screens (do not keep a `Console` on the bottom one).
pub fn run<B: Backend>(gfx: &Gfx, hid: &mut Hid, be: B) {
    let mut app = App::new(be);
    install_apt_hook();
    while apt_alive() {
        gfx.wait_for_vblank();
        if !app.update(&read_input(hid)) { break; }
        present(&mut app, gfx);
    }
    app.be.shutdown();
}
