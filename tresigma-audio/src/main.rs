#![feature(allocator_api)]
//! Phase 5 audio demo: plays the same ~10 s voice clip as Android (AAC-ADTS), iOS (M4A), Desktop (MP3) and Opus through
//! ndsp with streaming decode, then runs the mic plumbing + Opus encode benchmark. Log: sdmc:/tresigma-audio/log.txt
mod m4a;

use ctru::linear::LinearAllocator;
use ctru::prelude::*;
use ctru::services::ndsp::{wave::{Status, Wave}, AudioFormat, Ndsp, OutputMode};
use std::ffi::c_void;
use std::io::Write;

extern "C" {
    fn g_aac_open_adts(d: *const u8, len: core::ffi::c_long, rate: *mut u32, ch: *mut u32) -> *mut c_void;
    fn g_aac_open_asc(asc: *const u8, n: u32, rate: *mut u32, ch: *mut u32) -> *mut c_void;
    fn g_aac_decode(p: *mut c_void, d: *const u8, len: u32, out: *mut i16, cap: i32, used: *mut u32) -> i32;
    fn g_aac_close(p: *mut c_void);
    fn g_mp3_open() -> *mut c_void;
    fn g_mp3_decode(m: *mut c_void, d: *const u8, len: i32, out: *mut i16, used: *mut i32, hz: *mut i32) -> i32;
    fn g_mp3_close(m: *mut c_void);
    fn opus_decoder_create(fs: i32, ch: i32, err: *mut i32) -> *mut c_void;
    fn opus_decode(d: *mut c_void, data: *const u8, len: i32, pcm: *mut i16, frame: i32, fec: i32) -> i32;
    fn opus_decoder_destroy(d: *mut c_void);
    fn opus_encoder_create(fs: i32, ch: i32, app: i32, err: *mut i32) -> *mut c_void;
    fn opus_encoder_ctl(e: *mut c_void, req: i32, ...) -> i32;
    fn opus_encode(e: *mut c_void, pcm: *const i16, frame: i32, out: *mut u8, max: i32) -> i32;
    fn opus_encoder_destroy(e: *mut c_void);
}

static AAC: &[u8] = include_bytes!("../assets/android.aac");
static M4A: &[u8] = include_bytes!("../assets/ios.m4a");
static MP3: &[u8] = include_bytes!("../assets/desktop.mp3");
static OPK: &[u8] = include_bytes!("../assets/voice.opuspk");

const TICKS_PER_MS: f64 = 268_111.856;
fn now() -> u64 { unsafe { ctru_sys::svcGetSystemTick() } }

/// Pull-style mono decoder: append decoded PCM to `out`; false = end of stream.
trait Dec { fn rate(&self) -> u32; fn next(&mut self, out: &mut Vec<i16>) -> bool; }

struct AacAdts { h: *mut c_void, pos: usize, rate: u32 }
impl AacAdts {
    fn new() -> Self {
        let (mut r, mut c) = (0, 0);
        let h = unsafe { g_aac_open_adts(AAC.as_ptr(), AAC.len() as core::ffi::c_long, &mut r, &mut c) };
        assert!(!h.is_null());
        // faad2 leaves the rate at 0 for ADTS until the first frame: read the sampling-frequency index from the header
        const SR: [u32; 13] = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350];
        let _ = (&mut r, &mut c); AacAdts { h, pos: 0, rate: SR[(AAC[2] >> 2 & 15) as usize % 13] }
    }
}
impl Dec for AacAdts {
    fn rate(&self) -> u32 { self.rate }
    fn next(&mut self, out: &mut Vec<i16>) -> bool {
        if self.pos >= AAC.len() { return false; }
        let mut buf = [0i16; 2048]; let mut used = 0;
        let n = unsafe { g_aac_decode(self.h, AAC[self.pos..].as_ptr(), (AAC.len() - self.pos) as u32, buf.as_mut_ptr(), 2048, &mut used) };
        self.pos += used.max(1) as usize;
        if n > 0 { out.extend_from_slice(&buf[..n as usize]); } // n<=0 on the priming/error frame: just continue
        true
    }
}
impl Drop for AacAdts { fn drop(&mut self) { unsafe { g_aac_close(self.h) } } }

struct AacM4a { h: *mut c_void, m: m4a::M4a, i: usize, rate: u32 }
impl AacM4a {
    fn new() -> Self {
        let m = m4a::parse(M4A).expect("m4a parse"); let (mut r, mut c) = (0, 0);
        let h = unsafe { g_aac_open_asc(m.asc.as_ptr(), m.asc.len() as u32, &mut r, &mut c) };
        assert!(!h.is_null()); AacM4a { h, m, i: 0, rate: r }
    }
}
impl Dec for AacM4a {
    fn rate(&self) -> u32 { self.rate }
    fn next(&mut self, out: &mut Vec<i16>) -> bool {
        let Some(&(o, z)) = self.m.frames.get(self.i) else { return false };
        self.i += 1;
        let mut buf = [0i16; 2048]; let mut used = 0;
        let n = unsafe { g_aac_decode(self.h, M4A[o..].as_ptr(), z as u32, buf.as_mut_ptr(), 2048, &mut used) };
        if n > 0 { out.extend_from_slice(&buf[..n as usize]); }
        true
    }
}
impl Drop for AacM4a { fn drop(&mut self) { unsafe { g_aac_close(self.h) } } }

struct Mp3 { h: *mut c_void, pos: usize, hz: u32 }
impl Dec for Mp3 {
    fn rate(&self) -> u32 { self.hz }
    fn next(&mut self, out: &mut Vec<i16>) -> bool {
        if self.pos >= MP3.len() { return false; }
        let mut buf = [0i16; 2304]; let (mut used, mut hz) = (0, 0);
        let n = unsafe { g_mp3_decode(self.h, MP3[self.pos..].as_ptr(), (MP3.len() - self.pos).min(16384) as i32, buf.as_mut_ptr(), &mut used, &mut hz) };
        if used == 0 { return false; }
        self.pos += used as usize; if hz > 0 { self.hz = hz as u32; }
        out.extend_from_slice(&buf[..n as usize]); true
    }
}
impl Drop for Mp3 { fn drop(&mut self) { unsafe { g_mp3_close(self.h) } } }

const OPUS_RATE: i32 = 16000;
struct Opus { d: *mut c_void, pos: usize }
impl Dec for Opus {
    fn rate(&self) -> u32 { OPUS_RATE as u32 }
    fn next(&mut self, out: &mut Vec<i16>) -> bool {
        if self.pos + 2 > OPK.len() { return false; }
        let l = u16::from_le_bytes([OPK[self.pos], OPK[self.pos + 1]]) as usize; self.pos += 2;
        let mut buf = [0i16; 960];
        let n = unsafe { opus_decode(self.d, OPK[self.pos..].as_ptr(), l as i32, buf.as_mut_ptr(), 960, 0) };
        self.pos += l;
        if n > 0 { out.extend_from_slice(&buf[..n as usize]); } true
    }
}
impl Drop for Opus { fn drop(&mut self) { unsafe { opus_decoder_destroy(self.d) } } }

const WAVE_SAMPLES: usize = 4096; // ~93 ms @44.1k; 4 waves = 32 KB of linear RAM total
type Wv = Wave<Box<[u8], LinearAllocator>>;

struct Log<'a, 'b>(std::fs::File, &'a Console<'b>, &'a Console<'b>);
impl Log<'_, '_> { fn l(&mut self, s: String) { self.1.select(); println!("{s}"); let _ = writeln!(self.0, "{s}"); let _ = self.0.flush(); } }

struct Stats { name: &'static str, rate: u32, secs: f64, decode_ms: f64, waves: u32, done: u32, seq: u16, peak: i16, ok: bool }

fn play(ndsp: &Ndsp, apt: &Apt, gfx: &Gfx, log: &mut Log, name: &'static str, mut dec: Box<dyn Dec>) -> Stats {
    let rate = dec.rate();
    let mut ch = ndsp.channel(0).expect("channel");
    ch.set_format(AudioFormat::PCM16Mono); ch.set_sample_rate(rate as f32); ch.clear_queue();
    let mut waves: Vec<Wv> = (0..4).map(|_| Wave::new({ let mut v = Vec::with_capacity_in(WAVE_SAMPLES * 2, LinearAllocator); v.resize(WAVE_SAMPLES * 2, 0u8); v.into_boxed_slice() }, AudioFormat::PCM16Mono, false)).collect();
    let mut stage: Vec<i16> = Vec::with_capacity(WAVE_SAMPLES * 2); // bounded staging FIFO
    let (mut eof, mut ticks, mut total, mut queued, mut peak) = (false, 0u64, 0usize, 0u32, 0i16);
    let mut k = 0usize; let start = now();
    while apt.main_loop() {
        for w in waves.iter_mut() {
            if matches!(w.status(), Status::Queued | Status::Playing) { continue; }
            while stage.len() < WAVE_SAMPLES && !eof {
                let t0 = now(); let before = stage.len(); eof = !dec.next(&mut stage); ticks += now() - t0; total += stage.len() - before;
            }
            if stage.is_empty() { continue; }
            let n = stage.len().min(WAVE_SAMPLES);
            let buf = w.get_buffer_mut().unwrap();
            for (i, s) in stage[..n].iter().enumerate() { buf[2 * i..2 * i + 2].copy_from_slice(&s.to_le_bytes()); peak = peak.max(s.saturating_abs()); }
            for b in buf[2 * n..].iter_mut() { *b = 0; }
            stage.drain(..n);
            w.set_sample_count(n).unwrap();
            if ch.queue_wave(w).is_ok() { queued += 1; }
        }
        k += 1;
        if k % 6 == 0 {
            let secs = total as f64 / rate as f64;
            log.2.select();
            println!("\x1b[2;0H{name:<18} {rate} Hz\n gen {secs:5.2}s  play pos {:>7}   \n decode {:6.1} ms  = {:.2} ms/s     \n queued {queued} done {}   ",
                ch.sample_position(), ticks as f64 / TICKS_PER_MS, ticks as f64 / TICKS_PER_MS / secs.max(0.01), waves.iter().filter(|w| w.status() == Status::Done).count());
            log.1.select();
        }
        if eof && stage.is_empty() && waves.iter().all(|w| !matches!(w.status(), Status::Queued | Status::Playing)) { break; }
        if now() - start > 40 * 268_111_856 { break; } // 40 s watchdog (stuck DSP)
        gfx.wait_for_vblank();
    }
    let done = waves.iter().filter(|w| w.status() == Status::Done).count() as u32;
    let seq = ch.wave_sequence_id();
    let secs = total as f64 / rate as f64;
    let s = Stats { name, rate, secs, decode_ms: ticks as f64 / TICKS_PER_MS, waves: queued, done, seq, peak, ok: eof };
    log.l(format!("[play] {name}: {rate}Hz decoded {secs:.2}s in {:.1} ms (emu-clock) = {:.2} ms/s; waves queued {queued}, done(now) {done}, seq_id {seq}, sample_pos {}, peak {peak}, wall {:.1}s",
        s.decode_ms, s.decode_ms / secs, ch.sample_position(), (now() - start) as f64 / 268_111_856.0));
    ch.clear_queue(); drop(waves); s
}

// ---- mic ----
const MIC_SIZE: u32 = 0x30000;
fn mic_test(log: &mut Log, clip_pcm: &[i16]) {
    unsafe {
        let layout = std::alloc::Layout::from_size_align(MIC_SIZE as usize, 0x1000).unwrap();
        let buf = std::alloc::alloc_zeroed(layout);
        let r = ctru_sys::micInit(buf, MIC_SIZE);
        log.l(format!("[mic] micInit rc=0x{:08x} (0 = ok), sample data size {}", r as u32, ctru_sys::micGetSampleDataSize()));
        if r < 0 { return; }
        let size = ctru_sys::micGetSampleDataSize();
        let rc = ctru_sys::MICU_StartSampling(ctru_sys::MICU_ENCODING_PCM16_SIGNED, ctru_sys::MICU_SAMPLE_RATE_16360, 0, size, true);
        log.l(format!("[mic] StartSampling 16360Hz PCM16 loop rc=0x{:08x}", rc as u32));
        let mut enc_err = 0;
        let enc = opus_encoder_create(OPUS_RATE, 1, 2048, &mut enc_err);
        opus_encoder_ctl(enc, 4002, 24000i32); opus_encoder_ctl(enc, 4010, 5i32);
        let (mut rd, mut got, mut frames, mut bytes, mut ticks, mut mx, mut last_off) = (0u32, 0u64, 0u32, 0u32, 0u64, 0i16, 0u32);
        let (mut pos, mut res): (f64, Vec<i16>) = (0.0, vec![]); // linear resampler 16360 -> 16000
        let mut raw: Vec<i16> = vec![]; let mut offs_seen = 0u32;
        let t_start = now();
        while now() - t_start < 3 * 268_111_856 {
            let off = ctru_sys::micGetLastSampleOffset();
            if off != last_off { offs_seen += 1; last_off = off; }
            while rd != off {
                let s = std::ptr::read_volatile(buf.add(rd as usize) as *const i16);
                raw.push(s); mx = mx.max(s.saturating_abs()); rd += 2; if rd >= size { rd = 0; } got += 1;
            }
            // resample what we have
            let step = 16360.0 / 16000.0;
            while (pos as usize) + 1 < raw.len() { let i = pos as usize; let f = pos - i as f64; res.push((raw[i] as f64 * (1.0 - f) + raw[i + 1] as f64 * f) as i16); pos += step; }
            let drop = (pos as usize).min(raw.len()); raw.drain(..drop); pos -= drop as f64;
            while res.len() >= 320 {
                let mut out = [0u8; 400]; let t0 = now();
                let n = opus_encode(enc, res.as_ptr(), 320, out.as_mut_ptr(), 400); ticks += now() - t0;
                if n > 0 { bytes += n as u32; frames += 1; } res.drain(..320);
            }
            ctru_sys::svcSleepThread(5_000_000);
        }
        ctru_sys::MICU_StopSampling(); ctru_sys::micExit();
        log.l(format!("[mic] 3 s capture: {got} samples (expect ~49080 @16360Hz), offset changes {offs_seen}, peak {mx} (0 => emulator mic silent/null), opus frames {frames}, {bytes} B, encode {:.1} ms emu-clock", ticks as f64 / TICKS_PER_MS));
        opus_encoder_destroy(enc);
    }
    // Encode cost on real speech PCM (the decoded clip) at complexity 0/5/10, 20 ms frames @16 kHz
    for cx in [0i32, 5, 10] {
        unsafe {
            let mut e = 0; let enc = opus_encoder_create(OPUS_RATE, 1, 2048, &mut e);
            opus_encoder_ctl(enc, 4002, 24000i32); opus_encoder_ctl(enc, 4010, cx);
            let (mut ticks, mut bytes, mut out) = (0u64, 0usize, [0u8; 400]);
            for f in clip_pcm.chunks_exact(320) { let t0 = now(); let n = opus_encode(enc, f.as_ptr(), 320, out.as_mut_ptr(), 400); ticks += now() - t0; bytes += n.max(0) as usize; }
            let secs = clip_pcm.len() as f64 / 16000.0; let ms = ticks as f64 / TICKS_PER_MS;
            log.l(format!("[enc] opus 24 kbps VOIP complexity {cx}: {secs:.1}s audio -> {bytes} B ({:.1} kbps), {ms:.1} ms emu-clock = {:.2} ms/s", bytes as f64 * 8.0 / secs / 1000.0, ms / secs));
            opus_encoder_destroy(enc);
        }
    }
}

fn main() {
    let gfx = Gfx::new().unwrap(); let mut hid = Hid::new().unwrap(); let apt = Apt::new().unwrap();
    let top = Console::new(gfx.top_screen.borrow_mut());
    let bot = Console::new(gfx.bottom_screen.borrow_mut());
    top.select();
    let _ = std::fs::create_dir_all("sdmc:/tresigma-audio");
    let mut log = Log(std::fs::File::create("sdmc:/tresigma-audio/log.txt").unwrap(), &top, &bot);
    println!("\x1b[0;0Htresigma audio demo (Phase 5)");
    let ndsp = match Ndsp::new() { Ok(n) => n, Err(e) => { log.l(format!("Ndsp::new failed: {e:?} (needs sdmc:/3ds/dspfirm.cdc)")); return; } };
    let mut ndsp = ndsp; ndsp.set_output_mode(OutputMode::Mono);
    log.l("ndsp init ok".into());

    let mut all = vec![];
    for (name, mk) in [("AAC-LC ADTS (And)", 0), ("AAC-LC M4A (iOS)", 1), ("MP3 (Desktop)", 2), ("Opus 24k", 3)] {
        let dec: Box<dyn Dec> = match mk {
            0 => Box::new(AacAdts::new()), 1 => Box::new(AacM4a::new()),
            2 => Box::new(Mp3 { h: unsafe { g_mp3_open() }, pos: 0, hz: 44100 }),
            _ => { let mut e = 0; Box::new(Opus { d: unsafe { opus_decoder_create(OPUS_RATE, 1, &mut e) }, pos: 0 }) }
        };
        all.push(play(&ndsp, &apt, &gfx, &mut log, name, dec));
    }
    // PCM of the clip at 16 kHz (Opus-decoded) to benchmark the encoder on speech
    let mut pcm = vec![]; { let mut e = 0; let mut d = Opus { d: unsafe { opus_decoder_create(OPUS_RATE, 1, &mut e) }, pos: 0 }; while d.next(&mut pcm) {} }
    mic_test(&mut log, &pcm);
    for s in &all { log.l(format!("SUMMARY {} {}Hz {:.2}s decode {:.2} ms/s waves {}/{} seq {} peak {} {}", s.name, s.rate, s.secs, s.decode_ms / s.secs, s.waves, s.done, s.seq, s.peak, if s.ok { "OK" } else { "INCOMPLETE" })); }
    log.l("DONE (press START)".into());
    while apt.main_loop() { hid.scan_input(); if hid.keys_down().contains(KeyPad::START) { break; } gfx.wait_for_vblank(); }
}
