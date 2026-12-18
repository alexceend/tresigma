//! Voice-note screen (`Scr::Rec`): record, review, send. Kept out of mod.rs; `impl App` blocks may live in child modules.
//! Keys: X start/stop (and re-record), A send, B cancel; the buttons on the bottom screen do the same.
use super::{backend::{Backend, VoiceState}, gfx::*, inr, mmss, App, Input, Scr, R4};
use ctru::prelude::KeyPad;

const R_MAIN: R4 = (4, 150, 152, 40);
const R_SECOND: R4 = (164, 150, 152, 40);
const R_CANCEL: R4 = (4, 194, 312, 40);
pub const MAX_MS: u32 = 60_000;

impl<B: Backend> App<B> {
    /// From the chat: stop playback, open the recorder screen (recording starts with X).
    pub(super) fn enter_rec(&mut self) {
        self.be.att_stop();
        self.be.voice_cancel();
        self.typing = false;
        self.scr = Scr::Rec;
        self.dirty = 2;
    }
    fn leave_rec(&mut self) {
        self.be.voice_cancel();
        self.threads = self.be.list_threads();
        self.open_chat_by_id(); // reload: the sent note may be in the log already
        self.dirty = 2;
    }

    pub(super) fn update_rec(&mut self, inp: &Input) {
        let (d, t, st) = (&inp.down, inp.touch, self.be.voice_status());
        let tap = |r: R4| inp.tdown && inr(r, t);
        // the screen is redrawn every frame while something moves
        if matches!(st, VoiceState::Recording { .. } | VoiceState::Working { .. }) { self.dirty = 2; }
        match st {
            VoiceState::Idle => {
                if d.contains(KeyPad::X) || tap(R_MAIN) { if let Err(e) = self.be.voice_start() { self.rec_err = Some(e); } else { self.rec_err = None; } self.dirty = 2; }
                if d.contains(KeyPad::B) || tap(R_CANCEL) { self.leave_rec(); }
            }
            VoiceState::Recording { .. } => {
                if d.contains(KeyPad::X) || tap(R_MAIN) { self.be.voice_stop(); self.dirty = 2; }
                if d.contains(KeyPad::B) || tap(R_CANCEL) { self.leave_rec(); }
            }
            VoiceState::Ready { .. } => {
                if d.contains(KeyPad::A) || tap(R_MAIN) { if let Some(id) = self.chat.as_ref().map(|c| c.id) { self.be.voice_send(id); } self.dirty = 2; }
                if d.contains(KeyPad::X) || tap(R_SECOND) { self.be.voice_cancel(); if let Err(e) = self.be.voice_start() { self.rec_err = Some(e); } self.dirty = 2; }
                if d.contains(KeyPad::B) || tap(R_CANCEL) { self.leave_rec(); }
            }
            VoiceState::Working { .. } => { if d.contains(KeyPad::B) || tap(R_CANCEL) { self.leave_rec(); } }
            VoiceState::Sent => { self.leave_rec(); }
            VoiceState::Err(_) => { if d.contains(KeyPad::B) || d.contains(KeyPad::A) || tap(R_CANCEL) || tap(R_MAIN) { self.be.voice_cancel(); self.dirty = 2; } }
        }
    }

    pub(super) fn draw_rec(&self, top: &mut Canvas, bot: &mut Canvas) {
        let st = self.be.voice_status();
        top.clear(BG);
        top.fill(0, 0, 400, 22, PANEL);
        top.text(8, 3, "Nota de voz", FG);
        if let Some(c) = &self.chat { top.text_fit(392 - Canvas::width(&c.name).min(240), 3, &c.name, 240, DIM); }
        let (ms, level, bars) = match &st { VoiceState::Recording { ms, level, bars } => (*ms, *level, bars.as_slice()), VoiceState::Ready { ms } => (*ms, 0, &[][..]), _ => (0, 0, &[][..]) };
        let (title, col) = match &st {
            VoiceState::Idle => ("Listo para grabar", DIM),
            VoiceState::Recording { .. } => ("Grabando...", WARN),
            VoiceState::Ready { .. } => ("Grabacion lista", OKC),
            VoiceState::Working { text, .. } => (text.as_str(), ACC),
            VoiceState::Sent => ("Enviada", OKC),
            VoiceState::Err(e) => (e.as_str(), WARN),
        };
        top.text_c(200, 36, &format!("{} / {}", mmss(ms), mmss(MAX_MS)), FG);
        top.text_c(200, 60, title, col);
        // level meter: 40 segments, green -> yellow -> red
        for i in 0..40 {
            let on = (level as i32 * 40 / 255) > i;
            let c = if !on { PANEL } else if i < 26 { OKC } else if i < 34 { [0xf9, 0xe2, 0xaf] } else { WARN };
            top.fill(40 + i * 8, 92, 6, 22, c);
        }
        // waveform of the last ~12 s while recording, whole clip scaled otherwise
        top.fill(40, 130, 320, 1, DIM);
        let shown = &bars[bars.len().saturating_sub(100)..];
        for (i, b) in shown.iter().enumerate() {
            let h = 2 + *b as i32 * 36 / 255;
            top.fill(40 + i as i32 * 3, 150 - h / 2, 2, h, if matches!(st, VoiceState::Recording { .. }) { MINE } else { DIM });
        }
        let hint = match &st {
            VoiceState::Idle => self.rec_err.clone().unwrap_or_else(|| "X: empezar a grabar (maximo 60 s)".into()),
            VoiceState::Recording { .. } => "X: parar".into(),
            VoiceState::Ready { .. } => "A: enviar   X: grabar de nuevo".into(),
            VoiceState::Working { pct, .. } => format!("{pct}%"),
            _ => String::new(),
        };
        top.text_c(200, 200, &hint, if self.rec_err.is_some() && matches!(st, VoiceState::Idle) { WARN } else { DIM });

        bot.clear(BG);
        let pct = if let VoiceState::Working { pct, .. } = &st { Some(*pct) } else { None };
        if let Some(p) = pct {
            bot.rrect(20, 80, 280, 18, PANEL);
            bot.rrect(20, 80, 280 * p as i32 / 100, 18, OKC);
            bot.text_c(160, 110, "Enviando nota de voz", FG);
        }
        let (main, second): (Option<(&str, bool)>, Option<&str>) = match &st {
            VoiceState::Idle => (Some(("Grabar (X)", true)), None),
            VoiceState::Recording { .. } => (Some(("Parar (X)", true)), None),
            VoiceState::Ready { .. } => (Some(("Enviar (A)", true)), Some("Otra vez (X)")),
            VoiceState::Err(_) => (Some(("Aceptar (A)", true)), None),
            _ => (None, None),
        };
        for (rc, lab, col) in main.map(|m| (R_MAIN, m.0, if matches!(st, VoiceState::Ready { .. }) { OKC } else if matches!(st, VoiceState::Recording { .. }) { WARN } else { FG })).into_iter()
            .chain(second.map(|l| (R_SECOND, l, FG))).chain(std::iter::once((R_CANCEL, if matches!(st, VoiceState::Working { .. }) { "Cancelar (B)" } else { "Atras (B)" }, FG))) {
            bot.rrect(rc.0, rc.1, rc.2, rc.3, if inr(rc, self.touch) { SEL } else { THEIRS });
            bot.text_c(rc.0 + rc.2 / 2, rc.1 + (rc.3 - LINE) / 2, lab, col);
        }
    }
}
