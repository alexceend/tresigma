//! On-demand attachment pipeline for the UI: download (second TLS connection) -> verify+decrypt -> decode image / start voice playback.
//! One job at a time; every `tick` does one bounded step and the status text for the NEXT step is published first
//! (the UI draws it before the blocking work runs). Nothing is cached on disk (shortcut: re-download on every open).
use crate::{audio::Player, ui::backend::AttStatus};
use std::{collections::{HashMap, HashSet, VecDeque}, rc::Rc, time::{Duration, Instant}};
use tresigma_core::{attach::{self, Kind}, engine::{Dl, Engine, Net}, proto::AttachmentPointer, store::Storage, thumbs::{self, Auto, ThumbDb}};
use tresigma_media::{decode, decode_over, decrypt_in_place, Error as ME, Rgb, Target};
use crate::ui::gfx::{MINE, THEIRS};

enum Job { Idle, Start(AttachmentPointer), Dl(AttachmentPointer, u32), Decrypt(AttachmentPointer, Vec<u8>), Decode(AttachmentPointer, Vec<u8>) }

/// A chat preview waiting for the download channel.
struct Pv { ts: u64, p: AttachmentPointer, mine: bool }

pub struct Media {
    job: Job,
    ts: u64,
    /// `Some(outgoing)` while the running job is an automatic preview (no status text, result goes to `thumbs` + the cache).
    prev: Option<bool>,
    /// message of the running preview (`ts` stays the one the user opened: the audio status points at it)
    pts: u64,
    queue: VecDeque<Pv>,
    failed: HashSet<u64>,
    /// previews not fetched because the thread is not trusted (re-evaluated at every scan)
    untrusted: HashSet<u64>,
    /// BlurHash placeholders (sender-supplied string, validated) shown until the real preview arrives
    pub blurs: HashMap<u64, Rc<Rgb>>,
    /// Something else (the voice upload) owns the download socket.
    pub hold: bool,
    /// previews: fetched ok, skipped by the budget, failed, served from the cache; plus the last event label (never content)
    stats: [u32; 4],
    last: String,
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
    pub fn new() -> Self { Media { job: Job::Idle, ts: 0, prev: None, pts: 0, queue: VecDeque::new(), failed: HashSet::new(), untrusted: HashSet::new(), blurs: HashMap::new(), hold: false, stats: [0; 4], last: String::new(), status: AttStatus::Idle, player: None, thumbs: HashMap::new(), last_pos: Instant::now() } }
    pub fn status(&self) -> AttStatus { self.status.clone() }

    /// An image/sticker bubble whose preview is still on its way (not cached, not skipped, not failed).
    pub fn pending(&self, ts: u64, p: &AttachmentPointer) -> bool {
        matches!(attach::kind(p), Kind::Image | Kind::Sticker) && !self.thumbs.contains_key(&ts) && !self.failed.contains(&ts) && !self.untrusted.contains(&ts) && thumbs::policy(p, true) == Auto::Yes
    }
    pub fn diag(&self) -> String { format!("preview ok={} skip={} fail={} cached={} last={:?}", self.stats[0], self.stats[1], self.stats[2], self.stats[3], self.last) }

    /// Queue the automatic previews of `items` (newest first): cache hits are served at once, over-budget ones are skipped
    /// (their bubble keeps the "Abrir X" box), the rest wait for the download channel.
    pub fn want<S: Storage>(&mut self, items: Vec<(u64, AttachmentPointer, bool, bool)>, cache: Option<ThumbDb<S>>) {
        for (ts, p, mine, trusted) in items {
            if !self.blurs.contains_key(&ts) {
                if let Some(b) = p.blur_hash.as_deref().and_then(|h| tresigma_media::blurhash::decode(h, 64, 64)) {
                    if self.blurs.len() >= 96 { self.blurs.clear(); }
                    self.blurs.insert(ts, Rc::new(b));
                }
            }
            if self.thumbs.contains_key(&ts) || self.failed.contains(&ts) || self.queue.iter().any(|q| q.ts == ts) || (self.pts == ts && self.prev.is_some()) { continue; }
            if let Some((w, h, data)) = thumbs::id(&p).and_then(|id| cache.as_ref()?.get(&id)) {
                self.put_thumb(ts, Rgb { w, h, data });
                self.stats[3] += 1; self.last = "preview cached".into();
                continue;
            }
            match thumbs::policy(&p, trusted) {
                Auto::Yes => { self.untrusted.remove(&ts); self.queue.push_back(Pv { ts, p, mine }) }
                Auto::Skip("untrusted thread") => { if self.untrusted.insert(ts) { self.stats[1] += 1; self.last = "preview skip: untrusted thread".into(); } }
                Auto::Skip(why) => { self.failed.insert(ts); self.stats[1] += 1; self.last = format!("preview skip: {why}"); }
            }
        }
    }
    fn put_thumb(&mut self, ts: u64, t: Rgb) {
        if self.thumbs.len() >= 96 { self.thumbs.clear(); } // bounded RAM; the encrypted cache refills it
        self.thumbs.insert(ts, Rc::new(t));
    }
    /// Status text only for jobs the user asked for.
    fn busy(&mut self, m: String) { if self.prev.is_none() { self.status = AttStatus::Busy(m); } }

    pub fn open(&mut self, ts: u64, p: AttachmentPointer, mine: bool) {
        self.player = None;
        self.ts = ts;
        self.prev = None;
        match attach::kind(&p) {
            Kind::Sticker => { self.failed.remove(&ts); self.queue.retain(|q| q.ts != ts); self.queue.push_front(Pv { ts, p, mine }); self.job = Job::Idle; self.status = AttStatus::Idle; }
            Kind::Image | Kind::Voice | Kind::Audio => { self.status = AttStatus::Busy("Conectando...".into()); self.job = Job::Start(p); }
            Kind::Other => { self.status = AttStatus::Err("Tipo de adjunto no soportado".into()); self.job = Job::Idle; }
        }
    }
    pub fn toggle(&mut self) { if let Some(p) = &mut self.player { p.toggle(); self.sync_audio(); } }
    pub fn stop<S: Storage, N: Net>(&mut self, e: Option<&mut Engine<S, N>>) {
        if let Some(e) = e { e.dl_cancel(); }
        self.job = Job::Idle;
        self.prev = None;
        self.player = None;
        self.status = AttStatus::Idle;
    }
    fn fail(&mut self, m: String) {
        self.job = Job::Idle;
        if self.prev.take().is_some() { self.failed.insert(self.pts); self.stats[2] += 1; self.last = "preview fail".into(); return; }
        self.status = AttStatus::Err(m);
    }
    fn sync_audio(&mut self) {
        if let Some(p) = &self.player { self.status = AttStatus::Audio { ts: self.ts, paused: p.paused(), pos_ms: p.pos_ms() }; }
    }

    /// Returns true when the UI should redraw.
    pub fn tick<S: Storage, N: Net>(&mut self, e: Option<&mut Engine<S, N>>) -> bool {
        if let Some(p) = &mut self.player {
            p.pump();
            if p.finished() { self.player = None; self.status = AttStatus::Idle; return true; }
            if !p.paused() && self.last_pos.elapsed() > Duration::from_millis(250) { self.last_pos = Instant::now(); self.sync_audio(); return true; }
            if !p.paused() { return false; } // a paused note does not hold up the previews
        }
        if matches!(self.job, Job::Idle) && !self.hold && e.is_some() && matches!(self.status, AttStatus::Idle | AttStatus::Err(_) | AttStatus::Audio { paused: true, .. }) {
            if let Some(q) = self.queue.pop_front() { self.pts = q.ts; self.prev = Some(q.mine); self.job = Job::Start(q.p); }
        }
        match std::mem::replace(&mut self.job, Job::Idle) {
            Job::Idle => false,
            Job::Start(p) => {
                let Some(e) = e else { self.fail("Sin conexion".into()); return true };
                match if self.prev.is_some() { e.dl_start_cap(&p, thumbs::limits(&p).0) } else { e.dl_start(&p) } {
                    Ok(()) => { self.busy("Descargando 0%".into()); self.job = Job::Dl(p, 0); }
                    Err(m) => self.fail(m),
                }
                self.prev.is_none()
            }
            Job::Dl(p, pct) => {
                let Some(e) = e else { self.fail("Sin conexion".into()); return true };
                match e.dl_step(25) {
                    Err(m) => { let user = self.prev.is_none(); self.fail(m); user }
                    Ok(Dl::Progress(got, total)) => {
                        let n = total.or(p.size.map(|s| s as usize + 80)).map_or(0, |t| (got * 100 / t.max(1)).min(99) as u32);
                        let changed = n != pct;
                        if changed { self.busy(format!("Descargando {n}%")); }
                        self.job = Job::Dl(p, n);
                        changed && self.prev.is_none()
                    }
                    Ok(Dl::Done(b)) => { self.busy("Descifrando...".into()); self.job = Job::Decrypt(p, b); self.prev.is_none() }
                }
            }
            Job::Decrypt(p, mut b) => {
                match decrypt_in_place(&mut b, p.key.as_deref().unwrap_or(&[]), p.digest.as_deref().unwrap_or(&[]), p.size.unwrap_or(0)) {
                    Ok(()) => {
                        self.busy(if matches!(attach::kind(&p), Kind::Image | Kind::Sticker) { "Decodificando imagen..." } else { "Preparando audio..." }.into());
                        self.job = Job::Decode(p, b);
                    }
                    Err(x) => self.fail(why(x)),
                }
                true
            }
            Job::Decode(p, b) => {
                if let Some(mine) = self.prev {
                    // automatic preview: small, alpha composited over the bubble it will sit in; cached encrypted by attachment digest
                    let (t, bg) = if attach::kind(&p) == Kind::Sticker { (thumbs::STICKER, if mine { MINE } else { THEIRS }) } else { (thumbs::PREVIEW, tresigma_media::BG) };
                    // E3: the pixel cap is checked on the image's own header, not on the pointer's width/height
                    if tresigma_media::dimensions(&b).map_or(true, |(w, h)| w as u64 * h as u64 > thumbs::limits(&p).1 as u64) {
                        self.prev = None; self.job = Job::Idle; self.failed.insert(self.pts); self.stats[1] += 1; self.last = "preview skip: pixels".into();
                        return true;
                    }
                    match decode_over(&b, Target::Fit(t.0, t.1), bg) {
                        Ok(img) => {
                            if let (Some(e), Some(id)) = (e.as_ref(), thumbs::id(&p)) { ThumbDb::new(e.store.shared()).put(&id, img.w, img.h, &img.data); }
                            self.put_thumb(self.pts, img);
                            self.prev = None; self.stats[0] += 1; self.last = "preview ok".into();
                        }
                        Err(x) => { let _ = why(x); self.fail(String::new()); }
                    }
                    return true;
                }
                if attach::kind(&p) == Kind::Image {
                    match decode(&b, Target::Fit(400, 240)) {
                        Ok(img) => { self.thumbs.entry(self.ts).or_insert_with(|| Rc::new(thumb(&img))); self.status = AttStatus::Image(Rc::new(img)); }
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
