//! Software canvas over a 3DS BGR8 framebuffer (column-major, 240 px tall) + embedded proportional font.
use super::font_data::{ADV, DATA, H, OFF};

pub type Rgb = [u8; 3];
pub use tresigma_media::Rgb as Rgb2;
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
    /// Round profile photo (`img` scaled by nearest neighbour to `d` px) or, without one, a coloured disc with the initial of `name`.
    pub fn avatar(&mut self, x: i32, y: i32, d: i32, img: Option<&Rgb2>, name: &str) {
        let bg = initial_color(name);
        for gy in 0..d {
            for gx in 0..d {
                let (dx, dy) = (2 * gx - (d - 1), 2 * gy - (d - 1));
                if dx * dx + dy * dy > d * d { continue; }
                let c = match img {
                    Some(i) if i.w > 0 && i.h > 0 => { let (sx, sy) = ((gx * i.w as i32 / d) as usize, (gy * i.h as i32 / d) as usize); let p = (sy * i.w as usize + sx) * 3; [i.data[p], i.data[p + 1], i.data[p + 2]] }
                    _ => bg,
                };
                self.fill(x + gx, y + gy, 1, 1, c);
            }
        }
        if img.is_none() {
            let ch = name.chars().find(|c| c.is_alphanumeric()).map_or('?', |c| c.to_ascii_uppercase());
            self.text_c(x + d / 2, y + (d - LINE) / 2, &ch.to_string(), ONMINE);
        }
    }
    /// Message state ticks (1 = sent, 2 = delivered, 3 = read) in a 7x5 cell per tick; returns the width used.
    pub fn ticks(&mut self, x: i32, y: i32, state: u8, c: Rgb) -> i32 {
        let n = if state >= 2 { 2 } else { 1 };
        for k in 0..n {
            let ox = x + k * 4;
            for (dx, dy) in [(0, 2), (1, 3), (2, 4), (3, 3), (4, 2), (5, 1), (6, 0)] { self.fill(ox + dx, y + dy, 1, 2, c); }
        }
        7 + (n - 1) * 4
    }
    /// 9x9 clock face (disappearing messages).
    pub fn clock(&mut self, x: i32, y: i32, c: Rgb) {
        self.fill(x + 2, y, 5, 1, c); self.fill(x + 2, y + 8, 5, 1, c); self.fill(x, y + 2, 1, 5, c); self.fill(x + 8, y + 2, 1, 5, c);
        for (dx, dy) in [(1, 1), (7, 1), (1, 7), (7, 7)] { self.fill(x + dx, y + dy, 1, 1, c); }
        self.fill(x + 4, y + 2, 1, 3, c); self.fill(x + 4, y + 4, 3, 1, c);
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

/// Compact duration for timers and countdowns: 45s, 5m, 3h, 2d, 1sem (the unit is rounded down; a started countdown rounds up so it never shows 0).
pub fn dur(secs: u64) -> String {
    match secs { s if s >= 7 * 86400 => format!("{}sem", s / (7 * 86400)), s if s >= 86400 => format!("{}d", s / 86400), s if s >= 3600 => format!("{}h", s / 3600), s if s >= 60 => format!("{}m", s / 60), s => format!("{s}s") }
}

pub fn hhmm(ts: u64) -> String { format!("{:02}:{:02}", ts / 3600 % 24, ts / 60 % 60) }

/// Stable accent colour per name (Catppuccin Mocha accents).
pub fn initial_color(name: &str) -> Rgb {
    const P: [Rgb; 7] = [[0x89, 0xb4, 0xfa], [0xa6, 0xe3, 0xa1], [0xcb, 0xa6, 0xf7], [0xfa, 0xb3, 0x87], [0xf9, 0xe2, 0xaf], [0x94, 0xe2, 0xd5], [0xf5, 0xc2, 0xe7]];
    P[name.bytes().fold(0usize, |a, b| a.wrapping_mul(31).wrapping_add(b as usize)) % P.len()]
}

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
pub const READ_TICK: Rgb = [0x1f, 0x7a, 0x2e]; // darker green: readable on the blue bubble
pub const ACC: Rgb = [0xcb, 0xa6, 0xf7]; // mauve
