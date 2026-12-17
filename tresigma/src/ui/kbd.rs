//! Touch QWERTY keyboard for the bottom screen (320x240): accent row, shift, symbols, backspace, space, enter.
use super::gfx::*;
use super::Input;

#[derive(Clone, Copy, PartialEq)]
enum K { Ch(char), Shift, Back, Space, Enter, Sym }
pub enum KbdEv { None, Send, Close }
#[derive(Default)]
pub struct Kbd { sym: bool, shift: bool, pressed: Option<usize>, /** draw the draft as asterisks and cap its length (passphrase entry) */ pub mask: bool, /** label of the Enter key (default "Enviar") */ pub enter: &'static str }
const MAX_MASKED: usize = tresigma_core::crypt::MAX_PASS;

const BOX_H: i32 = 70;
const ACC: &str = "áéíóúüñ¿¡!";

impl Kbd {
    /// (x, y, w, h, label, key) for the current layer.
    fn keys(&self) -> Vec<(i32, i32, i32, i32, String, K)> {
        let mut v = vec![];
        let up = |c: char| if self.shift && !self.sym { c.to_uppercase().next().unwrap() } else { c };
        let mut row = |y: i32, mut x: i32, items: Vec<(Option<char>, i32, &str, K)>| {
            for (c, w, lab, k) in items {
                let (k, lab) = match c { Some(c) => (K::Ch(up(c)), up(c).to_string()), None => (k, lab.to_string()) };
                v.push((x, y, w - 2, 30, lab, k)); x += w;
            }
        };
        let chars = |s: &str| s.chars().map(|c| (Some(c), 32, "", K::Sym)).collect::<Vec<_>>();
        let y0 = BOX_H + 6;
        row(y0, 0, chars(ACC));
        if !self.sym {
            row(y0 + 32, 0, chars("qwertyuiop"));
            row(y0 + 64, 16, chars("asdfghjkl"));
            let mut r = vec![(None, 48, "Shift", K::Shift)]; r.extend(chars("zxcvbnm")); r.push((None, 48, "<-", K::Back));
            row(y0 + 96, 0, r);
        } else {
            row(y0 + 32, 0, chars("1234567890"));
            row(y0 + 64, 0, chars("-/:;()$&@\""));
            let mut r = vec![(None, 48, "", K::Sym)]; r.extend(chars(".,?'%#+")); r.push((None, 48, "<-", K::Back)); // key 0 is a dead spacer
            row(y0 + 96, 0, r);
        }
        row(y0 + 128, 0, vec![(None, 48, if self.sym { "ABC" } else { "123" }, K::Sym), (Some(','), 32, "", K::Sym), (None, 128, "", K::Space), (Some('.'), 32, "", K::Sym), (None, 80, if self.enter.is_empty() { "Enviar" } else { self.enter }, K::Enter)]);
        v
    }

    fn full(&self, d: &str) -> bool { self.mask && d.chars().count() >= MAX_MASKED }

    pub fn handle(&mut self, inp: &Input, draft: &mut String) -> KbdEv {
        let hit = |k: &[(i32, i32, i32, i32, String, K)], (tx, ty): (i32, i32)| k.iter().position(|e| tx >= e.0 && tx < e.0 + e.2 + 2 && ty >= e.1 && ty < e.1 + e.3 + 2);
        let keys = self.keys();
        self.pressed = inp.touch.and_then(|t| hit(&keys, t));
        if inp.down.contains(ctru::prelude::KeyPad::B) { return KbdEv::Close; }
        if inp.down.contains(ctru::prelude::KeyPad::Y) { draft.pop(); }
        if !inp.tdown { return KbdEv::None; }
        let Some(i) = self.pressed else { return KbdEv::None };
        match keys[i].5 {
            K::Ch(c) => { if !self.full(draft) { draft.push(c); } self.shift = false; }
            K::Space => { if !self.full(draft) { draft.push(' '); } }
            K::Back => { draft.pop(); }
            K::Shift => self.shift = !self.shift,
            K::Sym if keys[i].4.is_empty() => {}
            K::Sym => self.sym = !self.sym,
            K::Enter => return KbdEv::Send,
        }
        KbdEv::None
    }

    pub fn draw(&self, c: &mut Canvas, draft: &str) {
        c.clear(BG);
        c.rrect(4, 4, 312, BOX_H - 6, PANEL);
        let shown = if self.mask { "*".repeat(draft.chars().count()) } else { draft.to_string() };
        let lines = wrap(&format!("{shown}|"), 296);
        for (i, l) in lines.iter().skip(lines.len().saturating_sub(4)).enumerate() { c.text(10, 8 + i as i32 * LINE, l, FG); }
        for (i, (x, y, w, h, lab, k)) in self.keys().iter().enumerate() {
            if *k == K::Sym && lab.is_empty() { continue; }
            let on = self.pressed == Some(i) || (*k == K::Shift && self.shift);
            let col = if on { SEL } else if matches!(k, K::Ch(_) | K::Space) { PANEL } else { THEIRS };
            c.rrect(*x, *y, *w, *h, col);
            c.text_c(x + w / 2, y + (h - LINE) / 2, lab, if *k == K::Enter { OKC } else { FG });
        }
    }
}
