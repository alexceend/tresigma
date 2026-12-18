//! Voice-note playback: symphonia (AAC-LC ADTS / M4A, MP3; see tresigma-dec) through a bounded 4-wave ndsp queue (~32 KB linear RAM).
//! The decrypted file stays in RAM (<= 4 MiB, owned by the decoder); decoding is pulled one packet at a time from `pump`, called every frame.
use ctru::linear::LinearAllocator;
use ctru::services::ndsp::{wave::{Status, Wave}, AudioFormat, Channel, Ndsp, OutputMode};
use std::cell::Cell;
use tresigma_dec::Decoder;
use tresigma_core::attach::Fmt;

const WAVE_SAMPLES: usize = 4096; // ~93 ms @44.1k
type Wv = Wave<Box<[u8], LinearAllocator>>;

fn open(data: Vec<u8>, f: Fmt) -> Result<Decoder, String> {
    Decoder::new(data, match f { Fmt::Adts => "aac", Fmt::M4a => "m4a", Fmt::Mp3 => "mp3" })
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
    dec: Decoder,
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
        let dec = open(data, f)?;
        let rate = dec.rate();
        let mut ch = nd.channel(0).map_err(|_| "canal de audio ocupado".to_string())?;
        ch.set_format(AudioFormat::PCM16Mono);
        ch.set_sample_rate(rate as f32);
        ch.clear_queue();
        ch.set_paused(false); // the DSP channel keeps a pause left by the previous note
        let waves = (0..4).map(|_| Wave::new({ let mut v = Vec::with_capacity_in(WAVE_SAMPLES * 2, LinearAllocator); v.resize(WAVE_SAMPLES * 2, 0u8); v.into_boxed_slice() }, AudioFormat::PCM16Mono, false)).collect();
        Ok(Player { ch, dec, rate, waves, inflight: vec![0; 4], stage: Vec::with_capacity(WAVE_SAMPLES * 2), eof: false, done_samples: 0, paused: false })
    }

    /// Refill free waves; call every frame.
    pub fn pump(&mut self) {
        for (i, w) in self.waves.iter_mut().enumerate() {
            if self.inflight[i] != 0 && w.status() == Status::Done { self.done_samples += self.inflight[i]; self.inflight[i] = 0; }
            if self.inflight[i] != 0 { continue; }
            while self.stage.len() < WAVE_SAMPLES && !self.eof { self.eof = !self.dec.next(&mut self.stage).unwrap_or(false); } // an error ends playback like EOF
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
