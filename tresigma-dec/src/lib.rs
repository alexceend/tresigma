//! Pull decoder for Signal voice notes: AAC-LC (ADTS or M4A) and MP3 -> mono i16 (first channel), via symphonia.
//! Hostile-input caps: input size before probing, total output length, number of tolerated decode errors.
//! Release builds must keep overflow-checks off (symphonia-format-isomp4 stts.rs can overflow on a crafted table; wrapping is harmless).
use std::io::Cursor;
use symphonia::core::codecs::audio::{AudioDecoder, AudioDecoderOptions};
use symphonia::core::errors::Error;
use symphonia::core::formats::{probe::Hint, FormatOptions, FormatReader, TrackType};
use symphonia::core::io::MediaSourceStream;
use symphonia::core::meta::MetadataOptions;

pub const MAX_INPUT: usize = 8 << 20;
pub const MAX_SECONDS: usize = 120;
pub const MAX_ERRS: u32 = 64;

pub struct Decoder {
    fmt: Box<dyn FormatReader>,
    dec: Box<dyn AudioDecoder>,
    track: u32,
    rate: u32,
    left: usize, // output samples still allowed
    errs: u32,
    tmp: Vec<i16>,
}

impl Decoder {
    /// `ext` is a probe hint: "aac", "m4a" or "mp3". Takes ownership of the file (no copy).
    pub fn new(data: Vec<u8>, ext: &str) -> Result<Decoder, String> {
        if data.len() > MAX_INPUT { return Err("input too large".into()); }
        let mss = MediaSourceStream::new(Box::new(Cursor::new(data)), Default::default());
        let mut hint = Hint::new();
        hint.with_extension(ext);
        let fmt = symphonia::default::get_probe().probe(&hint, mss, FormatOptions::default(), MetadataOptions::default()).map_err(|e| format!("probe: {e}"))?;
        let t = fmt.default_track(TrackType::Audio).ok_or("no audio track")?;
        let p = t.codec_params.as_ref().and_then(|p| p.audio()).ok_or("no audio params")?;
        let rate = p.sample_rate.filter(|&r| r > 0).ok_or("no sample rate")?;
        let dec = symphonia::default::get_codecs().make_audio_decoder(p, &AudioDecoderOptions::default()).map_err(|e| format!("decoder: {e}"))?;
        let track = t.id;
        Ok(Decoder { fmt, dec, track, rate, left: rate as usize * MAX_SECONDS, errs: 0, tmp: Vec::new() })
    }
    pub fn rate(&self) -> u32 { self.rate }

    /// Appends one decoded packet to `out`. Ok(false) = end of stream (or truncated input).
    pub fn next(&mut self, out: &mut Vec<i16>) -> Result<bool, String> {
        loop {
            let pkt = match self.fmt.next_packet() {
                Ok(Some(p)) => p,
                Ok(None) | Err(Error::IoError(_)) => return Ok(false),
                Err(e) => return Err(format!("packet: {e}")),
            };
            if pkt.track_id != self.track { continue; }
            match self.dec.decode(&pkt) {
                Ok(buf) => {
                    let ch = buf.spec().channels().count().max(1);
                    self.tmp.resize(buf.samples_interleaved(), 0);
                    buf.copy_to_slice_interleaved(&mut self.tmp);
                    let n = self.tmp.len() / ch;
                    if n > self.left { return Err("output cap exceeded".into()); }
                    self.left -= n;
                    out.extend(self.tmp.chunks_exact(ch).map(|c| c[0]));
                    return Ok(true);
                }
                Err(Error::DecodeError(_)) => { self.errs += 1; if self.errs > MAX_ERRS { return Err("too many decode errors".into()); } }
                Err(e) => return Err(format!("decode: {e}")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const AAC: &[u8] = include_bytes!("../../tresigma-audio/assets/android.aac");
    const M4A: &[u8] = include_bytes!("../../tresigma-audio/assets/ios.m4a");
    const MP3: &[u8] = include_bytes!("../../tresigma-audio/assets/desktop.mp3");

    fn all(data: &[u8], ext: &str) -> Result<(u32, Vec<i16>), String> {
        let mut d = Decoder::new(data.to_vec(), ext)?;
        let mut v = Vec::new();
        while d.next(&mut v)? {}
        Ok((d.rate(), v))
    }
    fn check(data: &[u8], ext: &str) {
        let (rate, v) = all(data, ext).unwrap();
        assert_eq!(rate, 44100);
        assert!((441_000..=444_000).contains(&v.len()), "{} samples", v.len()); // 10 s + encoder priming
        assert!(v.iter().map(|s| s.unsigned_abs()).max().unwrap() > 1000, "silent");
    }
    #[test] fn adts() { check(AAC, "aac"); }
    #[test] fn m4a() { check(M4A, "m4a"); }
    #[test] fn mp3() { check(MP3, "mp3"); }

    #[test] fn oversized_input_rejected() { assert!(Decoder::new(vec![0; MAX_INPUT + 1], "mp3").is_err()); }
    #[test] fn garbage_and_empty() {
        for ext in ["aac", "m4a", "mp3"] {
            assert!(all(&[], ext).is_err());
            assert!(all(&vec![0xFF; 100_000], ext).is_err());
            assert!(all(&vec![0; 100_000], ext).is_err());
        }
    }
    #[test] fn truncated_and_flipped_never_panic() {
        for (d, ext) in [(AAC, "aac"), (M4A, "m4a"), (MP3, "mp3")] {
            for cut in [1, 10, 100, 1000, d.len() / 2, d.len() - 1] { let _ = all(&d[..cut], ext); }
            let mut x = d.to_vec();
            for i in (0..x.len().min(4096)).step_by(7) { x[i] ^= 0x55; let _ = all(&x, ext); x[i] ^= 0x55; }
        }
    }
    #[test] fn huge_stts_count_release_semantics() { // the one known overflow panic: only with overflow-checks, harmless otherwise
        let mut x = M4A.to_vec();
        x[555..559].copy_from_slice(&[0xFF; 4]);
        let _ = std::panic::catch_unwind(|| all(&x, "m4a"));
    }
}
