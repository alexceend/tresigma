//! tresigma UI (phase 3): link / conversation list / chat / touch keyboard, drawn straight into the
//! 3DS framebuffers. Plug a real store in by implementing `Backend`; entry point is `run`.
#![allow(dead_code)]
pub mod backend;
mod font_data;
pub mod gfx;
mod kbd;

use backend::{Backend, Msg, Thread};
use ctru::prelude::*;
use gfx::*;
use kbd::{Kbd, KbdEv};
use qrcode::{Color, EcLevel, QrCode};

/// One frame of input (physical keys + touch), so a demo script can drive the same code path.
#[derive(Clone)]
pub struct Input { pub down: KeyPad, pub held: KeyPad, pub touch: Option<(i32, i32)>, pub tdown: bool }
impl Input { fn any(&self) -> bool { !self.down.is_empty() || !self.held.is_empty() || self.touch.is_some() } }

#[derive(PartialEq, Clone, Copy)]
pub enum Scr { Link, List, Chat }

type R4 = (i32, i32, i32, i32);
fn inr(r: R4, t: Option<(i32, i32)>) -> bool { t.is_some_and(|(x, y)| x >= r.0 && x < r.0 + r.2 && y >= r.1 && y < r.1 + r.3) }

const LIST_ROW: i32 = 46; // bottom screen row height
const TOP_ROW: i32 = 26;
const TOP_ROWS: usize = 6;
const BOT_ROWS: usize = 5;
const R_UP: R4 = (288, 0, 32, 120);
const R_DN: R4 = (288, 120, 32, 120);
const R_DRAFT: R4 = (4, 6, 312, 66);
const R_SEND: R4 = (4, 84, 152, 40);
const R_WRITE: R4 = (164, 84, 152, 40);
const R_SUP: R4 = (4, 134, 152, 40);
const R_SDN: R4 = (164, 134, 152, 40);
const R_BACK: R4 = (4, 190, 312, 40);
const BUBBLE_W: i32 = 250;
const TOAST_FRAMES: u32 = 360; // ~6 s at 60 fps

struct Chat { id: u32, name: String, msgs: Vec<Msg>, lines: Vec<Vec<String>>, scroll: i32 }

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
}

impl<B: Backend> App<B> {
    pub fn new(be: B) -> Self {
        let scr = if be.linked() { Scr::List } else { Scr::Link };
        let threads = be.list_threads();
        let mut a = App { be, scr, dirty: 2, threads, sel: 0, chat: None, kbd: Kbd::default(), typing: false, draft: String::new(), touch: None, qr: None, qr_url: None, toast: None };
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
        let msgs = self.be.messages(t.id);
        let lines = msgs.iter().map(|m| wrap(&m.text, BUBBLE_W - 16)).collect();
        self.chat = Some(Chat { id: t.id, name: t.name.clone(), msgs, lines, scroll: 0 });
        self.scr = Scr::Chat;
    }
    fn send(&mut self) {
        let Some(c) = &self.chat else { return };
        let text = self.draft.trim().to_string();
        if text.is_empty() { return; }
        self.be.send_text(c.id, &text);
        self.draft.clear();
        self.typing = false;
        self.threads = self.be.list_threads();
        self.open_chat_by_id();
    }
    fn open_chat_by_id(&mut self) {
        let Some(id) = self.chat.as_ref().map(|c| c.id) else { return };
        if let Some(i) = self.threads.iter().position(|t| t.id == id) { self.sel = i; }
        self.open_chat();
    }
    fn total_h(c: &Chat) -> i32 { c.lines.iter().map(|l| l.len() as i32 * LINE + 20 + 6).sum() }
    fn scroll_by(&mut self, d: i32) {
        if let Some(c) = &mut self.chat { c.scroll = (c.scroll + d).clamp(0, (Self::total_h(c) - 214).max(0)); }
    }

    /// Returns false when the app should exit.
    pub fn update(&mut self, inp: &Input) -> bool {
        if inp.down.contains(KeyPad::START) { return false; }
        if inp.any() { self.dirty = 2; }
        self.touch = inp.touch;
        if let Some(t) = self.be.take_toast() { self.toast = Some((t, TOAST_FRAMES)); self.dirty = 2; }
        if let Some((_, n)) = &mut self.toast { *n -= 1; if *n == 0 { self.toast = None; self.dirty = 2; } }
        if self.be.tick() {
            self.dirty = 2;
            self.threads = self.be.list_threads();
            if self.scr == Scr::Chat { let s = self.chat.as_ref().map_or(0, |c| c.scroll); self.open_chat_by_id(); if let Some(c) = &mut self.chat { c.scroll = s; } }
        }
        if self.scr == Scr::Link { self.refresh_qr(); }
        if self.scr == Scr::Link && self.be.linked() { self.scr = Scr::List; self.qr = None; self.qr_url = None; self.threads = self.be.list_threads(); self.dirty = 2; }
        let n = self.threads.len();
        match self.scr {
            Scr::Link => {}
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
            }
            Scr::Chat if self.typing => {
                match self.kbd.handle(inp, &mut self.draft) { KbdEv::Send => self.send(), KbdEv::Close => self.typing = false, KbdEv::None => {} }
            }
            Scr::Chat => {
                let (h, d, t) = (&inp.held, &inp.down, inp.touch);
                if h.contains(KeyPad::DPAD_UP) { self.scroll_by(8); }
                if h.contains(KeyPad::DPAD_DOWN) { self.scroll_by(-8); }
                if d.contains(KeyPad::L) { self.scroll_by(180); }
                if d.contains(KeyPad::R) { self.scroll_by(-180); }
                if inr(R_SUP, t) { self.scroll_by(8); }
                if inr(R_SDN, t) { self.scroll_by(-8); }
                if d.contains(KeyPad::A) || (inp.tdown && (inr(R_WRITE, t) || inr(R_DRAFT, t))) { self.typing = true; }
                if inp.tdown && inr(R_SEND, t) { self.send(); }
                if d.contains(KeyPad::B) || (inp.tdown && inr(R_BACK, t)) { self.scr = Scr::List; self.chat = None; self.draft.clear(); }
            }
        }
        true
    }

    fn tfirst(&self) -> usize { self.sel.saturating_sub(TOP_ROWS - 1) }
    fn bfirst(&self) -> usize { self.sel.saturating_sub(BOT_ROWS - 1) }

    pub fn draw(&self, top: &mut Canvas, bot: &mut Canvas) {
        match self.scr {
            Scr::Link => self.draw_link(top, bot),
            Scr::List => self.draw_list(top, bot),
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
        top.text(8, 3, "tresigma", ACC);
        let st = self.be.status();
        let w = Canvas::width(&st).min(250);
        top.text_fit(392 - w, 3, &st, 250, DIM);
        let first = self.tfirst();
        for (k, t) in self.threads.iter().enumerate().skip(first).take(TOP_ROWS) {
            let y = 24 + (k - first) as i32 * TOP_ROW;
            if k == self.sel { top.rrect(2, y, 396, TOP_ROW - 2, SEL); }
            top.text_fit(10, y + 4, &t.name, 130, FG);
            top.text_fit(146, y + 4, &t.last, 190, if k == self.sel { FG } else { DIM });
            top.text(344, y + 4, &hhmm(t.ts), if k == self.sel { FG } else { DIM });
            if t.unread > 0 { top.rrect(380, y + 5, 16, 16, OKC); top.text_c(388, y + 5, &t.unread.to_string(), BG); }
        }
        top.fill(0, 184, 400, 1, DIM);
        if let Some(t) = self.threads.get(self.sel) {
            top.text(8, 188, &t.name, ACC);
            for (i, l) in wrap(&t.last, 384).iter().take(2).enumerate() { top.text(8, 205 + i as i32 * LINE, l, FG); }
        }

        bot.clear(BG);
        let first = self.bfirst();
        for (k, t) in self.threads.iter().enumerate().skip(first).take(BOT_ROWS) {
            let y = (k - first) as i32 * LIST_ROW;
            let pressed = inr((0, y, 288, LIST_ROW), self.touch);
            bot.rrect(2, y + 2, 284, LIST_ROW - 4, if pressed { SEL } else if k == self.sel { ROWSEL } else { PANEL });
            bot.text_fit(10, y + 6, &t.name, 200, FG);
            bot.text_fit(10, y + 24, &t.last, 230, DIM);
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
        for (m, lines) in c.msgs.iter().zip(&c.lines).rev() {
            let h = lines.len() as i32 * LINE + 20;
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
            let tw = Canvas::width(&hhmm(m.ts));
            let w = lines.iter().map(|l| Canvas::width(l)).max().unwrap_or(0).max(tw) + 16;
            let x = if m.from_me { 400 - 14 - w } else { 8 };
            top.rrect(x, y, w, h, if m.from_me { MINE } else { THEIRS });
            let tc = if m.from_me { ONMINE } else { FG };
            for (i, l) in lines.iter().enumerate() { top.text(x + 8, y + 3 + i as i32 * LINE, l, tc); }
            top.text(x + w - 8 - tw, y + h - 17, &hhmm(m.ts), if m.from_me { [0x45, 0x47, 0x5a] } else { DIM });
        }
        let tot = Self::total_h(c);
        if tot > 214 { // scrollbar
            let (bh, span) = (30.max(214 * 214 / tot), 214);
            let by = 22 + (span - bh) - (span - bh) * c.scroll / (tot - 214).max(1);
            top.fill(397, by, 3, bh, DIM);
        }
        top.set_clip(0, 240);
        top.fill(0, 0, 400, 22, PANEL);
        top.text(8, 3, &c.name, FG);
        top.text(392 - Canvas::width(&format!("{} msgs", c.msgs.len())), 3, &format!("{} msgs", c.msgs.len()), DIM);
    }

    fn draw_chat_bottom(&self, bot: &mut Canvas) {
        bot.clear(BG);
        let r = R_DRAFT;
        bot.rrect(r.0, r.1, r.2, r.3, PANEL);
        if self.draft.is_empty() { bot.text(12, 12, "Toca para escribir...", DIM); }
        let lines = wrap(&self.draft, 296);
        for (i, l) in lines.iter().skip(lines.len().saturating_sub(4)).enumerate() { bot.text(12, 10 + i as i32 * LINE, l, FG); }
        let ok = !self.draft.trim().is_empty();
        for (rc, lab, col) in [(R_SEND, "Enviar", if ok { OKC } else { DIM }), (R_WRITE, "Escribir (A)", FG), (R_SUP, "Subir", FG), (R_SDN, "Bajar", FG), (R_BACK, "Atras (B)", FG)] {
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
    loop {
        gfx.wait_for_vblank();
        if !app.update(&read_input(hid)) { break; }
        present(&mut app, gfx);
    }
}
