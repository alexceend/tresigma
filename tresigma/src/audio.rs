//! Voice-note playback: faad2 (AAC-LC ADTS / M4A) and minimp3 through a bounded 4-wave ndsp queue (~32 KB linear RAM).
//! The decrypted file stays in RAM (<= 4 MiB); decoding is pulled one wave at a time from `pump`, called every frame.
//! faad2 is GPL-2 (see docs/attachments.md). Mirrors tresigma-audio/src/main.rs, which was verified in Azahar.
use ctru::linear::LinearAllocator;
use ctru::services::ndsp::{wave::{Status, Wave}, AudioFormat, Channel, Ndsp, OutputMode};
use std::{cell::Cell, ffi::c_void};
use tresigma_core::attach::Fmt;

#[path = "../../tresigma-audio/src/m4a.rs"]
mod m4a;

extern "C" {
    fn g_aac_open_adts(d: *const u8, len: core::ffi::c_long, rate: *mut u32, ch: *mut u32) -> *mut c_void;
    fn g_aac_open_asc(asc: *const u8, n: u32, rate: *mut u32, ch: *mut u32) -> *mut c_void;
    fn g_aac_decode(p: *mut c_void, d: *const u8, len: u32, out: *mut i16, cap: i32, used: *mut u32) -> i32;
    fn g_aac_close(p: *mut c_void);
    fn g_mp3_open() -> *mut c_void;
    fn g_mp3_decode(m: *mut c_void, d: *const u8, len: i32, out: *mut i16, used: *mut i32, hz: *mut i32) -> i32;
    fn g_mp3_close(m: *mut c_void);
}

const WAVE_SAMPLES: usize = 4096; // ~93 ms @44.1k
type Wv = Wave<Box<[u8], LinearAllocator>>;

enum Dec {
    Adts { h: *mut c_void, pos: usize },
    M4a { h: *mut c_void, m: m4a::M4a, i: usize },
    Mp3 { h: *mut c_void, pos: usize },
}
impl Drop for Dec {
    fn drop(&mut self) { unsafe { match self { Dec::Adts { h, .. } | Dec::M4a { h, .. } => g_aac_close(*h), Dec::Mp3 { h, .. } => g_mp3_close(*h) } } }
}

/// Opens the decoder; returns it with the sample rate.
fn open(d: &[u8], f: Fmt) -> Result<(Dec, u32), String> {
    const SR: [u32; 13] = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350];
    let (mut r, mut c) = (0u32, 0u32);
    match f {
        Fmt::Adts => {
            let h = unsafe { g_aac_open_adts(d.as_ptr(), d.len() as core::ffi::c_long, &mut r, &mut c) };
            if h.is_null() || d.len() < 3 { return Err("AAC no valido".into()); }
            // faad2 leaves the rate at 0 for ADTS until the first frame: use the header's sampling-frequency index
            Ok((Dec::Adts { h, pos: 0 }, SR[(d[2] >> 2 & 15) as usize % 13]))
        }
        Fmt::M4a => {
            let m = m4a::parse(d).ok_or("M4A no valido")?;
            let h = unsafe { g_aac_open_asc(m.asc.as_ptr(), m.asc.len() as u32, &mut r, &mut c) };
            if h.is_null() { return Err("M4A no valido".into()); }
            Ok((Dec::M4a { h, m, i: 0 }, r))
        }
        Fmt::Mp3 => Ok((Dec::Mp3 { h: unsafe { g_mp3_open() }, pos: 0 }, 44100)),
    }
}

impl Dec {
    /// Append one decoded frame (mono) to `out`; false = end of stream.
    fn next(&mut self, d: &[u8], out: &mut Vec<i16>, rate: &mut u32) -> bool {
        match self {
            Dec::Adts { h, pos } => {
                if *pos >= d.len() { return false; }
                let mut buf = [0i16; 2048]; let mut used = 0;
                let n = unsafe { g_aac_decode(*h, d[*pos..].as_ptr(), (d.len() - *pos) as u32, buf.as_mut_ptr(), 2048, &mut used) };
                *pos += used.max(1) as usize;
                if n > 0 { out.extend_from_slice(&buf[..n as usize]); }
                true
            }
            Dec::M4a { h, m, i } => {
                let Some(&(o, z)) = m.frames.get(*i) else { return false };
                *i += 1;
                let mut buf = [0i16; 2048]; let mut used = 0;
                let n = unsafe { g_aac_decode(*h, d[o..].as_ptr(), z as u32, buf.as_mut_ptr(), 2048, &mut used) };
                if n > 0 { out.extend_from_slice(&buf[..n as usize]); }
                true
            }
            Dec::Mp3 { h, pos } => {
                if *pos >= d.len() { return false; }
                let mut buf = [0i16; 2304]; let (mut used, mut hz) = (0, 0);
                let n = unsafe { g_mp3_decode(*h, d[*pos..].as_ptr(), (d.len() - *pos).min(16384) as i32, buf.as_mut_ptr(), &mut used, &mut hz) };
                if used == 0 { return false; }
                *pos += used as usize;
                if hz > 0 { *rate = hz as u32; }
                out.extend_from_slice(&buf[..n.max(0) as usize]);
                true
            }
        }
    }
}

thread_local! { static NDSP: Cell<Option<&'static Ndsp>> = const { Cell::new(None) }; }
/// ndsp is initialised once and leaked so channels can live in `Player` (shortcut: never released before exit).
fn ndsp() -> Result<&'static Ndsp, String> {
    if let Some(n) = NDSP.with(Cell::get) { return Ok(n); }
    let mut n = Ndsp::new().map_err(|_| "Sin audio (falta sdmc:/3ds/dspfirm.cdc)".to_string())?;
    n.set_output_mode(OutputMode::Mono);
    let n: &'static Ndsp = Box::leak(Box::new(n));
    NDSP.with(|c| c.set(Some(n)));
    Ok(n)
}

pub struct Player {
    ch: Channel<'static>,
    data: Vec<u8>,
    dec: Dec,
    rate: u32,
    waves: Vec<Wv>,
    inflight: Vec<usize>, // samples in each wave while queued/playing, 0 = free
    stage: Vec<i16>,
    eof: bool,
    done_samples: usize,
    paused: bool,
}

impl Player {
    pub fn new(data: Vec<u8>, f: Fmt) -> Result<Player, String> {
        let nd = ndsp()?;
        let (dec, rate) = open(&data, f)?;
        let mut ch = nd.channel(0).map_err(|_| "canal de audio ocupado".to_string())?;
        ch.set_format(AudioFormat::PCM16Mono);
        ch.set_sample_rate(rate as f32);
        ch.clear_queue();
        let waves = (0..4).map(|_| Wave::new({ let mut v = Vec::with_capacity_in(WAVE_SAMPLES * 2, LinearAllocator); v.resize(WAVE_SAMPLES * 2, 0u8); v.into_boxed_slice() }, AudioFormat::PCM16Mono, false)).collect();
        Ok(Player { ch, data, dec, rate, waves, inflight: vec![0; 4], stage: Vec::with_capacity(WAVE_SAMPLES * 2), eof: false, done_samples: 0, paused: false })
    }

    /// Refill free waves; call every frame.
    pub fn pump(&mut self) {
        for (i, w) in self.waves.iter_mut().enumerate() {
            if self.inflight[i] != 0 && w.status() == Status::Done { self.done_samples += self.inflight[i]; self.inflight[i] = 0; }
            if self.inflight[i] != 0 { continue; }
            while self.stage.len() < WAVE_SAMPLES && !self.eof { self.eof = !self.dec.next(&self.data, &mut self.stage, &mut self.rate); }
            if self.stage.is_empty() { continue; }
            let n = self.stage.len().min(WAVE_SAMPLES);
            let Ok(buf) = w.get_buffer_mut() else { continue };
            for (k, s) in self.stage[..n].iter().enumerate() { buf[2 * k..2 * k + 2].copy_from_slice(&s.to_le_bytes()); }
            self.stage.drain(..n);
            if w.set_sample_count(n).is_ok() && self.ch.queue_wave(w).is_ok() { self.inflight[i] = n; }
        }
    }
    pub fn finished(&self) -> bool { self.eof && self.stage.is_empty() && self.inflight.iter().all(|&n| n == 0) }
    pub fn paused(&self) -> bool { self.paused }
    pub fn toggle(&mut self) { self.paused = !self.paused; self.ch.set_paused(self.paused); }
    pub fn pos_ms(&self) -> u32 {
        let cur = if self.waves.iter().any(|w| w.status() == Status::Playing) { self.ch.sample_position() } else { 0 };
        ((self.done_samples + cur) as u64 * 1000 / self.rate.max(1) as u64) as u32
    }
}
impl Drop for Player { fn drop(&mut self) { self.ch.clear_queue(); } }
