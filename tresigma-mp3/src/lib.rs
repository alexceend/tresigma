//! Voice-note encoder: 16 kHz mono MPEG-2 Layer III (what Signal Desktop sends as `audio/mpeg`).
//! Safe wrapper over shine (third_party/shine, LGPL-2.0-or-later). Pure CPU, no I/O, host-testable.
use std::ffi::{c_int, c_uchar};

#[repr(C)]
struct Wave { channels: c_int, samplerate: c_int }
#[repr(C)]
struct Mpeg { mode: c_int, bitrate: c_int, emphasis: c_int, copyright: c_int, original: c_int, quality: c_int }
#[repr(C)]
struct Config { wave: Wave, mpeg: Mpeg }
type Handle = *mut core::ffi::c_void;
extern "C" {
    fn shine_set_config_mpeg_defaults(m: *mut Mpeg);
    fn shine_check_config(rate: c_int, kbps: c_int) -> c_int;
    fn shine_initialise(c: *const Config) -> Handle;
    fn shine_samples_per_pass(h: Handle) -> c_int;
    fn shine_encode_buffer_interleaved(h: Handle, d: *const i16, written: *mut c_int) -> *mut c_uchar;
    fn shine_flush(h: Handle, written: *mut c_int) -> *mut c_uchar;
    fn shine_close(h: Handle);
}

pub const RATE: u32 = 16000;
pub const KBPS: u32 = 32;

pub struct Mp3Enc { h: Handle, pass: usize, buf: Vec<i16>, failed: bool }

impl Mp3Enc {
    /// `quality` 0 = no psychoacoustic model (fastest), 1 = masking model.
    pub fn new(quality: i32) -> Option<Self> {
        unsafe {
            if shine_check_config(RATE as c_int, KBPS as c_int) < 0 { return None; }
            let mut mpeg: Mpeg = std::mem::zeroed();
            shine_set_config_mpeg_defaults(&mut mpeg);
            mpeg.mode = 3; // SHINE_MONO
            mpeg.bitrate = KBPS as c_int;
            mpeg.quality = quality;
            let h = shine_initialise(&Config { wave: Wave { channels: 1, samplerate: RATE as c_int }, mpeg });
            if h.is_null() { return None; }
            Some(Mp3Enc { h, pass: shine_samples_per_pass(h) as usize, buf: Vec::new(), failed: false })
        }
    }
    /// Samples consumed per internal pass (576 at 16 kHz).
    pub fn samples_per_pass(&self) -> usize { self.pass }
    fn take(&mut self, p: *mut c_uchar, n: c_int, out: &mut Vec<u8>) {
        if n < 0 { self.failed = true; } else if n > 0 { out.extend_from_slice(unsafe { std::slice::from_raw_parts(p, n as usize) }); }
    }
    /// Feed any number of 16 kHz mono samples; whole frames (possibly none) are appended to `out`.
    pub fn encode(&mut self, pcm: &[i16], out: &mut Vec<u8>) {
        self.buf.extend_from_slice(pcm);
        while self.buf.len() >= self.pass && !self.failed {
            let mut n = 0;
            let p = unsafe { shine_encode_buffer_interleaved(self.h, self.buf.as_ptr(), &mut n) };
            self.take(p, n, out);
            self.buf.drain(..self.pass);
        }
    }
    /// Pads the tail with silence, drains the bit reservoir. False if the C encoder ran out of memory.
    pub fn finish(mut self, out: &mut Vec<u8>) -> bool {
        if !self.buf.is_empty() && !self.failed {
            let pad = vec![0i16; self.pass - self.buf.len()];
            self.encode(&pad, out);
        }
        let mut n = 0;
        let p = unsafe { shine_flush(self.h, &mut n) };
        self.take(p, n, out);
        !self.failed
    }
}
impl Drop for Mp3Enc { fn drop(&mut self) { unsafe { shine_close(self.h) } } }

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn tone(secs: f32) -> Vec<i16> {
        (0..(RATE as f32 * secs) as usize).map(|i| {
            let t = i as f32 / RATE as f32;
            (9000.0 * (t * 440.0 * 6.2831853).sin() + 4000.0 * (t * 1250.0 * 6.2831853).sin()) as i16
        }).collect()
    }
    fn encode_all(pcm: &[i16], chunk: usize, q: i32) -> Vec<u8> {
        let mut e = Mp3Enc::new(q).unwrap();
        let mut out = vec![];
        for c in pcm.chunks(chunk) { e.encode(c, &mut out); }
        assert!(e.finish(&mut out));
        out
    }

    #[test]
    fn framing_is_mpeg2_layer3_16k_mono_cbr() {
        let out = encode_all(&tone(2.0), 1000, 0);
        let flen = 72 * KBPS as usize * 1000 / RATE as usize; // MPEG-2 LSF Layer III: 72 * kbps / kHz
        assert_eq!(flen, 144);
        let (mut pos, mut frames) = (0, 0);
        while pos + 4 <= out.len() {
            let h = &out[pos..pos + 4];
            assert_eq!(h[0], 0xFF, "sync at {pos}");
            assert_eq!(h[1] & 0xFE, 0xF2, "MPEG-2 layer III at {pos}");
            assert_eq!(h[2] >> 4, 4, "bitrate index 4 = 32 kbit/s (MPEG-2)");
            assert_eq!((h[2] >> 2) & 3, 2, "16 kHz");
            assert_eq!(h[3] >> 6, 3, "mono");
            pos += flen + ((h[2] >> 1) & 1) as usize;
            frames += 1;
        }
        assert_eq!(pos, out.len());
        assert!((frames as i32 - (2 * 16000 / 576) as i32).abs() <= 3, "{frames} frames");
    }

    #[test]
    fn chunking_does_not_change_output() {
        let pcm = tone(1.0);
        assert_eq!(encode_all(&pcm, 576, 0), encode_all(&pcm, 333, 0));
    }

    #[test]
    fn ffmpeg_decodes_it() {
        let Ok(v) = Command::new("ffprobe").arg("-version").output() else { eprintln!("ffprobe missing, skipped"); return };
        assert!(v.status.success());
        let pcm = tone(3.0);
        let out = encode_all(&pcm, 480, 1);
        let d = std::env::temp_dir().join(format!("tresigma-mp3-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("t.mp3");
        std::fs::write(&f, &out).unwrap();
        let p = Command::new("ffprobe").args(["-v", "error", "-show_entries", "stream=codec_name,sample_rate,channels:format=duration", "-of", "default=nw=1"]).arg(&f).output().unwrap();
        let s = String::from_utf8_lossy(&p.stdout).to_string();
        assert!(p.status.success() && s.contains("codec_name=mp3") && s.contains("sample_rate=16000") && s.contains("channels=1"), "{s} {}", String::from_utf8_lossy(&p.stderr));
        let dur: f32 = s.lines().find_map(|l| l.strip_prefix("duration=")).unwrap().parse().unwrap();
        assert!((dur - 3.0).abs() < 0.2, "duration {dur}");
        let o = Command::new("ffmpeg").args(["-v", "error", "-i"]).arg(&f).args(["-f", "s16le", "-ar", "16000", "-ac", "1", "-"]).output().unwrap();
        assert!(o.status.success() && o.stderr.is_empty(), "{}", String::from_utf8_lossy(&o.stderr));
        let dec: Vec<i16> = o.stdout.chunks_exact(2).map(|b| i16::from_le_bytes([b[0], b[1]])).collect();
        assert!(dec.len() >= pcm.len());
        // magnitude of the 440 Hz component (phase shifts with the decoder delay, magnitude does not)
        let g = |x: &[i16], f: f32| {
            let (mut c, mut s) = (0f64, 0f64);
            for (i, v) in x.iter().enumerate() { let a = 6.2831853 * f * i as f32 / 16000.0; c += *v as f64 * a.cos() as f64; s += *v as f64 * a.sin() as f64; }
            (c * c + s * s).sqrt() / x.len() as f64
        };
        let (a, b) = (g(&pcm[4000..12000], 440.0), g(&dec[4000..12000], 440.0));
        assert!((a - b).abs() / a < 0.15, "orig {a} decoded {b}");
        std::fs::remove_dir_all(&d).ok();
    }
}
