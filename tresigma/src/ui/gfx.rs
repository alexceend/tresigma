//! Software canvas over a 3DS BGR8 framebuffer (column-major, 240 px tall) + embedded proportional font.
use super::font_data::{ADV, DATA, H, OFF};

pub type Rgb = [u8; 3];
pub const LINE: i32 = H as i32;

pub struct Canvas<'a> { pub buf: &'a mut [u8], pub w: i32, clip: (i32, i32) }

impl<'a> Canvas<'a> {
    pub fn new(buf: &'a mut [u8], w: i32) -> Self { Canvas { buf, w, clip: (0, 240) } }
    /// Restrict drawing to rows y0..y1 (used for scrolling lists).
    pub fn set_clip(&mut self, y0: i32, y1: i32) { self.clip = (y0.max(0), y1.min(240)); }

    fn off(&self, x: i32, y: i32) -> usize { (x as usize * 240 + 239 - y as usize) * 3 }

    pub fn fill(&mut self, x: i32, y: i32, w: i32, h: i32, c: Rgb) {
        let (y0, y1) = (y.max(self.clip.0), (y + h).min(self.clip.1));
        for x in x.max(0)..(x + w).min(self.w) {
            for y in y0..y1 { let o = self.off(x, y); self.buf[o..o + 3].copy_from_slice(&[c[2], c[1], c[0]]); }
        }
    }
    /// Rect with 1px cut corners.
    pub fn rrect(&mut self, x: i32, y: i32, w: i32, h: i32, c: Rgb) {
        self.fill(x + 1, y, w - 2, h, c);
        self.fill(x, y + 1, w, h - 2, c);
    }
    /// Opaque RGB888 image at (x, y), clipped.
    pub fn blit(&mut self, x: i32, y: i32, w: i32, h: i32, rgb: &[u8]) {
        for gx in 0..w {
            let px = x + gx;
            if px < 0 || px >= self.w { continue; }
            for gy in 0..h {
                let py = y + gy;
                if py < self.clip.0 || py >= self.clip.1 { continue; }
                let (o, s) = (self.off(px, py), (gy * w + gx) as usize * 3);
                self.buf[o] = rgb[s + 2]; self.buf[o + 1] = rgb[s + 1]; self.buf[o + 2] = rgb[s];
            }
        }
    }
    pub fn clear(&mut self, c: Rgb) { let (a, b) = self.clip; self.clip = (0, 240); self.fill(0, 0, self.w, 240, c); self.clip = (a, b); }

    fn glyph(c: char) -> usize { let cp = c as usize; if (0x20..0x100).contains(&cp) { cp - 0x20 } else { 0x3f - 0x20 } }
    pub fn width(s: &str) -> i32 { s.chars().map(|c| ADV[Self::glyph(c)] as i32).sum() }

    /// Draw `s` with its cell top at `y`; returns the x after the last glyph.
    pub fn text(&mut self, mut x: i32, y: i32, s: &str, c: Rgb) -> i32 {
        for ch in s.chars() {
            let g = Self::glyph(ch);
            let (w, o) = (ADV[g] as i32, OFF[g] as usize);
            for gx in 0..w {
                let px = x + gx;
                if px < 0 || px >= self.w { continue; }
                for gy in 0..H as i32 {
                    let a = DATA[o + gy as usize * w as usize + gx as usize] as i32;
                    let py = y + gy;
                    if a == 0 || py < self.clip.0 || py >= self.clip.1 { continue; }
                    let p = self.off(px, py);
                    for k in 0..3 { let d = self.buf[p + k] as i32; self.buf[p + k] = (d + (c[2 - k] as i32 - d) * a / 255) as u8; }
                }
            }
            x += w;
        }
        x
    }
    pub fn text_c(&mut self, cx: i32, y: i32, s: &str, c: Rgb) { self.text(cx - Self::width(s) / 2, y, s, c); }
    /// Truncate with "..." to fit `maxw`.
    pub fn text_fit(&mut self, x: i32, y: i32, s: &str, maxw: i32, c: Rgb) {
        if Self::width(s) <= maxw { self.text(x, y, s, c); return; }
        let mut t = String::new();
        for ch in s.chars() { if Self::width(&t) + Self::width(&String::from(ch)) + Self::width("...") > maxw { break; } t.push(ch); }
        t.push_str("...");
        self.text(x, y, &t, c);
    }
    pub fn tri(&mut self, cx: i32, cy: i32, up: bool, c: Rgb) {
        for i in 0..5 { let w = if up { 2 * i + 1 } else { 9 - 2 * i }; self.fill(cx - w / 2, cy - 2 + i, w, 1, c); }
    }
}

/// Greedy word wrap to `maxw` pixels; honours '\n', splits over-long words by character.
pub fn wrap(s: &str, maxw: i32) -> Vec<String> {
    let mut out = vec![];
    for para in s.split('\n') {
        let mut cur = String::new();
        for word in para.split(' ') {
            let try_ = if cur.is_empty() { word.to_string() } else { format!("{cur} {word}") };
            if Canvas::width(&try_) <= maxw { cur = try_; continue; }
            if !cur.is_empty() { out.push(std::mem::take(&mut cur)); }
            for ch in word.chars() {
                if Canvas::width(&format!("{cur}{ch}")) > maxw && !cur.is_empty() { out.push(std::mem::take(&mut cur)); }
                cur.push(ch);
            }
        }
        out.push(cur);
    }
    out
}

pub fn hhmm(ts: u64) -> String { format!("{:02}:{:02}", ts / 3600 % 24, ts / 60 % 60) }

// Catppuccin Mocha
pub const BG: Rgb = [0x1e, 0x1e, 0x2e]; // base
pub const PANEL: Rgb = [0x31, 0x32, 0x44]; // surface0
pub const SEL: Rgb = [0x58, 0x5b, 0x70]; // surface2
pub const ROWSEL: Rgb = [0x45, 0x47, 0x5a]; // surface1
pub const FG: Rgb = [0xcd, 0xd6, 0xf4]; // text
pub const DIM: Rgb = [0xa6, 0xad, 0xc8]; // subtext0
pub const MINE: Rgb = [0x89, 0xb4, 0xfa]; // blue
pub const ONMINE: Rgb = [0x11, 0x11, 0x1b]; // crust
pub const THEIRS: Rgb = [0x45, 0x47, 0x5a]; // surface1
pub const OKC: Rgb = [0xa6, 0xe3, 0xa1]; // green
pub const WARN: Rgb = [0xf3, 0x8b, 0xa8]; // red
pub const ACC: Rgb = [0xcb, 0xa6, 0xf7]; // mauve
