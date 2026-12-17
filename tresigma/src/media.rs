//! On-demand attachment pipeline for the UI: download (second TLS connection) -> verify+decrypt -> decode image / start voice playback.
//! One job at a time; every `tick` does one bounded step and the status text for the NEXT step is published first
//! (the UI draws it before the blocking work runs). Nothing is cached on disk (shortcut: re-download on every open).
use crate::{audio::Player, ui::backend::AttStatus};
use std::{collections::HashMap, rc::Rc, time::{Duration, Instant}};
use tresigma_core::{attach::{self, Kind}, engine::{Dl, Engine, Net}, proto::AttachmentPointer, store::Storage};
use tresigma_media::{decode, decrypt_in_place, Error as ME, Rgb, Target};

enum Job { Idle, Start(AttachmentPointer), Dl(AttachmentPointer, u32), Decrypt(AttachmentPointer, Vec<u8>), Decode(AttachmentPointer, Vec<u8>) }

pub struct Media {
    job: Job,
    ts: u64,
    status: AttStatus,
    player: Option<Player>,
    pub thumbs: HashMap<u64, Rc<Rgb>>,
    last_pos: Instant,
}

fn why(e: ME) -> String {
    match e {
        ME::BadDigest | ME::BadMac => "Adjunto corrupto o manipulado".into(),
        ME::TooLarge | ME::TooManyPixels(..) => "Adjunto demasiado grande".into(),
        ME::Unsupported(f) => format!("Formato no soportado ({f})"),
        e => format!("Adjunto invalido ({e})"),
    }
}

/// Centre-square box-filtered thumbnail (<= 64x64, never upscaled).
fn thumb(i: &Rgb) -> Rgb {
    let (w, h) = (i.w as usize, i.h as usize);
    let s = w.min(h);
    let d = s.min(64);
    let (x0, y0) = ((w - s) / 2, (h - s) / 2);
    let mut data = Vec::with_capacity(d * d * 3);
    for y in 0..d {
        for x in 0..d {
            let (xa, xb, ya, yb) = (x * s / d, ((x + 1) * s / d).max(x * s / d + 1), y * s / d, ((y + 1) * s / d).max(y * s / d + 1));
            let (mut acc, mut n) = ([0u32; 3], 0u32);
            for sy in ya..yb { for sx in xa..xb { let p = ((y0 + sy) * w + x0 + sx) * 3; for c in 0..3 { acc[c] += i.data[p + c] as u32; } n += 1; } }
            for c in acc { data.push((c / n) as u8); }
        }
    }
    Rgb { w: d as u16, h: d as u16, data }
}

impl Media {
    pub fn new() -> Self { Media { job: Job::Idle, ts: 0, status: AttStatus::Idle, player: None, thumbs: HashMap::new(), last_pos: Instant::now() } }
    pub fn status(&self) -> AttStatus { self.status.clone() }

    pub fn open(&mut self, ts: u64, p: AttachmentPointer) {
        self.player = None;
        self.ts = ts;
        match attach::kind(&p) {
            Kind::Image | Kind::Voice | Kind::Audio => { self.status = AttStatus::Busy("Conectando...".into()); self.job = Job::Start(p); }
            Kind::Other => { self.status = AttStatus::Err("Tipo de adjunto no soportado".into()); self.job = Job::Idle; }
        }
    }
    pub fn toggle(&mut self) { if let Some(p) = &mut self.player { p.toggle(); self.sync_audio(); } }
    pub fn stop<S: Storage, N: Net>(&mut self, e: Option<&mut Engine<S, N>>) {
        if let Some(e) = e { e.dl_cancel(); }
        self.job = Job::Idle;
        self.player = None;
        self.status = AttStatus::Idle;
    }
    fn fail(&mut self, m: String) { self.job = Job::Idle; self.status = AttStatus::Err(m); }
    fn sync_audio(&mut self) {
        if let Some(p) = &self.player { self.status = AttStatus::Audio { ts: self.ts, paused: p.paused(), pos_ms: p.pos_ms() }; }
    }

    /// Returns true when the UI should redraw.
    pub fn tick<S: Storage, N: Net>(&mut self, e: Option<&mut Engine<S, N>>) -> bool {
        if let Some(p) = &mut self.player {
            p.pump();
            if p.finished() { self.player = None; self.status = AttStatus::Idle; return true; }
            if !p.paused() && self.last_pos.elapsed() > Duration::from_millis(250) { self.last_pos = Instant::now(); self.sync_audio(); return true; }
            return false;
        }
        match std::mem::replace(&mut self.job, Job::Idle) {
            Job::Idle => false,
            Job::Start(p) => {
                let Some(e) = e else { self.fail("Sin conexion".into()); return true };
                match e.dl_start(&p) {
                    Ok(()) => { self.status = AttStatus::Busy("Descargando 0%".into()); self.job = Job::Dl(p, 0); }
                    Err(m) => self.fail(m),
                }
                true
            }
            Job::Dl(p, pct) => {
                let Some(e) = e else { self.fail("Sin conexion".into()); return true };
                match e.dl_step(25) {
                    Err(m) => { self.fail(m); true }
                    Ok(Dl::Progress(got, total)) => {
                        let n = total.or(p.size.map(|s| s as usize + 80)).map_or(0, |t| (got * 100 / t.max(1)).min(99) as u32);
                        let changed = n != pct;
                        if changed { self.status = AttStatus::Busy(format!("Descargando {n}%")); }
                        self.job = Job::Dl(p, n);
                        changed
                    }
                    Ok(Dl::Done(b)) => { self.status = AttStatus::Busy("Descifrando...".into()); self.job = Job::Decrypt(p, b); true }
                }
            }
            Job::Decrypt(p, mut b) => {
                match decrypt_in_place(&mut b, p.key.as_deref().unwrap_or(&[]), p.digest.as_deref().unwrap_or(&[]), p.size.unwrap_or(0)) {
                    Ok(()) => {
                        self.status = AttStatus::Busy(if attach::kind(&p) == Kind::Image { "Decodificando imagen..." } else { "Preparando audio..." }.into());
                        self.job = Job::Decode(p, b);
                    }
                    Err(x) => self.fail(why(x)),
                }
                true
            }
            Job::Decode(p, b) => {
                if attach::kind(&p) == Kind::Image {
                    match decode(&b, Target::Fit(400, 240)) {
                        Ok(img) => { self.thumbs.insert(self.ts, Rc::new(thumb(&img))); self.status = AttStatus::Image(Rc::new(img)); }
                        Err(x) => self.fail(why(x)),
                    }
                } else {
                    match attach::sniff(&b, p.content_type.as_deref().unwrap_or("")).ok_or_else(|| "Formato de audio no soportado".to_string()).and_then(|f| Player::new(b, f)) {
                        Ok(pl) => { self.player = Some(pl); self.sync_audio(); }
                        Err(m) => self.fail(m),
                    }
                }
                true
            }
        }
    }
}
