//! Voice notes out: mic (libctru MICU ring, PCM16 at 16360 Hz) -> linear resample to 16 kHz -> MP3 encoder one frame at a time
//! while recording, then pad + encrypt + upload (tresigma_core::upload) + queue the message. One clip at a time; every `tick`
//! does one bounded step so the single-threaded UI keeps running. Format choice: docs/voice-send.md.
//! Release builds read the real mic; `--features sim-primary` synthesises a speech-like tone (the emulator mic is silent).
use crate::ui::backend::VoiceState;
use std::time::{Duration, Instant};
use tresigma_core::{engine::{Engine, Net}, store::Storage, upload::{self, Up, UploadJob}};
use tresigma_mp3::Mp3Enc;

pub const MAX_SECS: u32 = 60;
const MIN_SECS: f32 = 0.5;
const MIC_RATE: f64 = 16360.0;
const OUT_RATE: f64 = 16000.0;
/// Cost note: encoder quality 0 = no psychoacoustic model (cheapest on the 267 MHz ARM11).
const QUALITY: i32 = 0;
#[cfg(not(feature = "sim-primary"))]
const MIC_SIZE: u32 = 0x30000; // ~6 s of ring, enough to ride out one blocking TLS connect

#[cfg(not(feature = "sim-primary"))]
struct Mic { buf: *mut u8, layout: std::alloc::Layout, size: u32, rd: u32 }
#[cfg(not(feature = "sim-primary"))]
impl Mic {
    fn open() -> Result<Mic, String> {
        unsafe {
            let layout = std::alloc::Layout::from_size_align(MIC_SIZE as usize, 0x1000).map_err(|_| "memoria")?;
            let buf = std::alloc::alloc_zeroed(layout);
            if buf.is_null() { return Err("Sin memoria para el microfono".into()); }
            if ctru_sys::micInit(buf, MIC_SIZE) < 0 { std::alloc::dealloc(buf, layout); return Err("Microfono no disponible".into()); }
            let size = ctru_sys::micGetSampleDataSize();
            if ctru_sys::MICU_StartSampling(ctru_sys::MICU_ENCODING_PCM16_SIGNED, ctru_sys::MICU_SAMPLE_RATE_16360, 0, size, true) < 0 {
                ctru_sys::micExit();
                std::alloc::dealloc(buf, layout);
                return Err("No se pudo iniciar el microfono".into());
            }
            Ok(Mic { buf, layout, size, rd: 0 })
        }
    }
    fn read(&mut self, out: &mut Vec<i16>) {
        unsafe {
            let off = ctru_sys::micGetLastSampleOffset();
            while self.rd != off && self.rd + 2 <= self.size {
                out.push(std::ptr::read_volatile(self.buf.add(self.rd as usize) as *const i16));
                self.rd += 2;
                if self.rd >= self.size { self.rd = 0; }
            }
        }
    }
}
#[cfg(not(feature = "sim-primary"))]
impl Drop for Mic {
    fn drop(&mut self) { unsafe { let _ = ctru_sys::MICU_StopSampling(); ctru_sys::micExit(); std::alloc::dealloc(self.buf, self.layout); } }
}

/// Simulator source: ~2.5 syllables per second of a 150 Hz voice with harmonics, delivered in real time.
#[cfg(feature = "sim-primary")]
struct Mic { t0: Instant, n: u64 }
#[cfg(feature = "sim-primary")]
impl Mic {
    fn open() -> Result<Mic, String> { Ok(Mic { t0: Instant::now(), n: 0 }) }
    fn read(&mut self, out: &mut Vec<i16>) {
        let want = (self.t0.elapsed().as_secs_f64() * MIC_RATE) as u64;
        while self.n < want {
            let t = self.n as f32 / MIC_RATE as f32;
            let env = (0.5 + 0.5 * (t * 2.5 * std::f32::consts::TAU).sin()).powi(2);
            let w = t * 150.0 * std::f32::consts::TAU;
            out.push((env * (6000.0 * w.sin() + 3000.0 * (2.0 * w).sin() + 1500.0 * (3.0 * w).sin() + 700.0 * (5.0 * w).sin())) as i16);
            self.n += 1;
        }
    }
}

pub struct Clip { mp3: Vec<u8>, secs: f32, bars: Vec<u8> }

struct Recorder {
    mic: Mic,
    raw: Vec<i16>,
    pos: f64,
    enc: Option<Mp3Enc>,
    mp3: Vec<u8>,
    n16: usize,
    peaks: Vec<u8>,
    pk: i32,
    pk_n: usize,
    level: u8,
    cpu: Duration,
}

impl Recorder {
    fn new() -> Result<Self, String> {
        let enc = Some(Mp3Enc::new(QUALITY).ok_or("Sin codificador de audio")?);
        Ok(Recorder { mic: Mic::open()?, raw: vec![], pos: 0.0, enc, mp3: Vec::with_capacity(64 * 1024), n16: 0, peaks: vec![], pk: 0, pk_n: 0, level: 0, cpu: Duration::ZERO })
    }
    fn secs(&self) -> f32 { self.n16 as f32 / OUT_RATE as f32 }

    /// Move what the mic has captured through resampler and encoder. Returns true if the display changed.
    fn pump(&mut self) -> bool {
        let before = self.raw.len();
        self.mic.read(&mut self.raw);
        if self.raw.len() == before { return false; }
        let t0 = Instant::now();
        // shortcut: linear interpolation 16360 -> 16000 Hz without an anti-alias filter (voice band is far below 8 kHz)
        let step = MIC_RATE / OUT_RATE;
        let mut res: Vec<i16> = Vec::with_capacity(self.raw.len());
        while (self.pos as usize) + 1 < self.raw.len() {
            let (i, f) = (self.pos as usize, self.pos.fract());
            res.push((self.raw[i] as f64 * (1.0 - f) + self.raw[i + 1] as f64 * f) as i16);
            self.pos += step;
        }
        let used = (self.pos as usize).min(self.raw.len());
        self.raw.drain(..used);
        self.pos -= used as f64;
        let mut chunk_peak = 0i32;
        for s in &res {
            let a = (*s as i32).abs();
            chunk_peak = chunk_peak.max(a);
            self.pk = self.pk.max(a);
            self.pk_n += 1;
            if self.pk_n == 1600 { self.peaks.push((self.pk * 255 / 32767).min(255) as u8); (self.pk, self.pk_n) = (0, 0); } // 100 ms per bar
        }
        // fast attack, slow decay; sqrt curve so that quiet speech still moves the meter
        let now = ((chunk_peak as f32 / 32767.0).sqrt() * 255.0) as u8;
        self.level = now.max(self.level.saturating_sub(24));
        self.n16 += res.len();
        if let Some(e) = &mut self.enc { e.encode(&res, &mut self.mp3); }
        self.cpu += t0.elapsed();
        true
    }

    fn finish(mut self) -> Result<(Clip, Duration), String> {
        self.pump();
        let secs = self.secs();
        if secs < MIN_SECS { return Err("Demasiado corto".into()); }
        let (cpu, mut mp3) = (self.cpu, std::mem::take(&mut self.mp3));
        let (peaks, enc) = (std::mem::take(&mut self.peaks), self.enc.take().ok_or("codificador")?);
        drop(self.mic);
        if !enc.finish(&mut mp3) { return Err("Fallo del codificador".into()); }
        Ok((Clip { bars: waveform(&peaks), mp3, secs }, cpu))
    }
}

/// <= 64 bars (Signal allows 100), scaled so that the loudest is 255.
fn waveform(peaks: &[u8]) -> Vec<u8> {
    let n = peaks.len().min(64);
    if n == 0 { return vec![]; }
    let bars: Vec<u8> = (0..n).map(|i| { let (a, b) = (i * peaks.len() / n, ((i + 1) * peaks.len() / n).max(i * peaks.len() / n + 1)); peaks[a..b.min(peaks.len())].iter().copied().max().unwrap_or(0) }).collect();
    let m = bars.iter().copied().max().unwrap_or(1).max(1) as u32;
    bars.iter().map(|b| (*b as u32 * 255 / m) as u8).collect()
}

struct Meta { key: Vec<u8>, digest: [u8; 32], size: u32, secs: f32, bars: Vec<u8>, ts: u64 }
enum Ph { Idle, Rec(Box<Recorder>), Ready(Clip), Prep(Clip, String), Up(UploadJob, Meta, String, u32, &'static str), Sent, Err(String) }

pub struct VoiceCtl { ph: Ph, last_ui: Instant, /** encoder CPU of the last clip, for the sim log */ pub last_cpu: Duration }

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64) }

impl VoiceCtl {
    pub fn new() -> Self { VoiceCtl { ph: Ph::Idle, last_ui: Instant::now(), last_cpu: Duration::ZERO } }
    pub fn busy(&self) -> bool { matches!(self.ph, Ph::Up(..) | Ph::Prep(..)) }

    pub fn start(&mut self) -> Result<(), String> {
        if self.busy() { return Err("Espera a que termine el envio".into()); }
        self.ph = Ph::Idle; // drops a previous clip
        self.ph = Ph::Rec(Box::new(Recorder::new()?));
        Ok(())
    }
    pub fn stop(&mut self) {
        if let Ph::Rec(r) = std::mem::replace(&mut self.ph, Ph::Idle) {
            self.ph = match r.finish() { Ok((c, cpu)) => { self.last_cpu = cpu; Ph::Ready(c) } Err(e) => Ph::Err(e) };
        }
    }
    /// Drop everything (mic, buffers). The caller closes the CDN socket if an upload was running.
    pub fn cancel(&mut self) { self.ph = Ph::Idle; }
    pub fn send(&mut self, aci: String) {
        if let Ph::Ready(c) = std::mem::replace(&mut self.ph, Ph::Idle) { self.ph = Ph::Prep(c, aci); } else if !matches!(self.ph, Ph::Up(..) | Ph::Prep(..)) { self.ph = Ph::Idle; }
    }
    pub fn status(&self) -> VoiceState {
        match &self.ph {
            Ph::Idle => VoiceState::Idle,
            Ph::Rec(r) => VoiceState::Recording { ms: (r.secs() * 1000.0) as u32, level: r.level, bars: r.peaks.clone() },
            Ph::Ready(c) => VoiceState::Ready { ms: (c.secs * 1000.0) as u32 },
            Ph::Prep(..) => VoiceState::Working { text: "Cifrando...".into(), pct: 0 },
            Ph::Up(_, _, _, p, t) => VoiceState::Working { text: (*t).into(), pct: *p },
            Ph::Sent => VoiceState::Sent,
            Ph::Err(e) => VoiceState::Err(e.clone()),
        }
    }

    /// Returns true when the UI should redraw.
    pub fn tick<S: Storage, N: Net>(&mut self, e: Option<&mut Engine<S, N>>) -> bool {
        match std::mem::replace(&mut self.ph, Ph::Idle) {
            Ph::Rec(mut r) => {
                let moved = r.pump();
                let full = r.secs() >= MAX_SECS as f32;
                self.ph = Ph::Rec(r);
                if full { self.stop(); return true; }
                if moved && self.last_ui.elapsed() > Duration::from_millis(80) { self.last_ui = Instant::now(); return true; }
                false
            }
            Ph::Prep(c, aci) => {
                let Some(_) = e else { self.ph = Ph::Err("Sin conexion".into()); return true };
                let mut key = vec![0u8; 64];
                let mut iv = [0u8; 16];
                crate::net::rand_bytes(&mut key);
                crate::net::rand_bytes(&mut iv);
                let size = c.mp3.len() as u32;
                let mut padded = c.mp3;
                padded.resize(upload::padded_size(padded.len()), 0);
                let blob = tresigma_media::encrypt(&padded, &key, iv);
                drop(padded);
                let digest = tresigma_media::digest(&blob);
                self.ph = match UploadJob::new(blob) {
                    Ok(job) => Ph::Up(job, Meta { key, digest, size, secs: c.secs, bars: c.bars, ts: now_ms() }, aci, 0, "Preparando subida..."),
                    Err(m) => Ph::Err(m),
                };
                true
            }
            Ph::Up(mut job, m, aci, pct, txt) => {
                let Some(e) = e else { self.ph = Ph::Err("Sin conexion".into()); return true };
                match job.step(e, 20) {
                    Err(msg) => { self.ph = Ph::Err(msg); true }
                    Ok(Up::Working(p, t)) => { let ch = p != pct || t != txt; self.ph = Ph::Up(job, m, aci, p, t); ch }
                    Ok(Up::Done(form)) => {
                        let mut uuid = [0u8; 16];
                        crate::net::rand_bytes(&mut uuid);
                        let ptr = upload::pointer(&form, "audio/mpeg", &m.key, &m.digest, m.size, m.secs, m.bars, m.ts, uuid);
                        e.enqueue_att(&aci, &ptr, m.ts);
                        self.ph = Ph::Sent;
                        true
                    }
                }
            }
            other => { self.ph = other; false }
        }
    }
}
