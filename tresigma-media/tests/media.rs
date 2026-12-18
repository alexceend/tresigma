use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use tresigma_media::*;

struct Count;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let c = CUR.fetch_add(l.size(), Relaxed) + l.size();
        PEAK.fetch_max(c, Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { CUR.fetch_sub(l.size(), Relaxed); System.dealloc(p, l) }
}
#[global_allocator]
static A: Count = Count;

const KEY: [u8; 64] = { let mut k = [0u8; 64]; let mut i = 0; while i < 64 { k[i] = i as u8; i += 1; } k };

// Independent vector: built with `openssl enc -aes-256-cbc` + python hmac/hashlib (not with our encrypt()).
const VEC: &str = "6465666768696a6b6c6d6e6f707172735613da1c68d3f95c7b3fae4abb1ce5caea2007e1aa1161e6113f9ca82a985e3eeddc05b3bb4603ea19949e825158934afa24f2bb0adf213fcbaad69f0daa2562c1126c1ef8afad9766ab7832fe302954";
const VEC_DIGEST: &str = "b5522c7a511387ab0cb4a9f69e88fd8bf4d40a3fdd103789b164d0b6dfd1990f";

#[test]
fn openssl_vector() {
    let mut b = hex::decode(VEC).unwrap();
    let d = hex::decode(VEC_DIGEST).unwrap();
    decrypt_in_place(&mut b, &KEY, &d, 26).unwrap(); // 36 bytes encrypted, size truncates the zero padding
    assert_eq!(b, b"tresigma attachment vector");
}

#[test]
fn tamper_and_errors() {
    let blob = encrypt(b"hello", &KEY, [7; 16]);
    let d = digest(&blob);
    let mut ok = blob.clone();
    decrypt_in_place(&mut ok, &KEY, &d, 5).unwrap();
    assert_eq!(ok, b"hello");
    let mut t = blob.clone(); t[20] ^= 1;
    assert_eq!(decrypt_in_place(&mut t, &KEY, &d, 5), Err(Error::BadDigest));
    // right digest of tampered blob, MAC still catches it
    assert_eq!(decrypt_in_place(&mut t.clone(), &KEY, &digest(&t), 5), Err(Error::BadMac));
    assert_eq!(decrypt_in_place(&mut blob.clone(), &KEY[..63], &d, 5), Err(Error::BadKey));
    assert_eq!(decrypt_in_place(&mut blob.clone(), &KEY, &d, 6), Err(Error::BadSize));
    assert_eq!(decrypt_in_place(&mut blob.clone(), &KEY, &[0; 32], 5), Err(Error::BadDigest));
    assert_eq!(decrypt_in_place(&mut vec![0; 10], &KEY, &d, 5), Err(Error::TooShort));
    assert_eq!(decrypt_in_place(&mut vec![0; MAX_ATTACHMENT + 1], &KEY, &d, 5), Err(Error::TooLarge));
    let mut wrong = KEY; wrong[40] ^= 1; // MAC key wrong
    assert_eq!(decrypt_in_place(&mut blob.clone(), &wrong, &d, 5), Err(Error::BadMac));
}

fn photo(w: u16, h: u16, progressive: bool) -> Vec<u8> {
    let mut rgb = Vec::with_capacity(w as usize * h as usize * 3);
    for y in 0..h as u32 { for x in 0..w as u32 {
        rgb.extend_from_slice(&[(x * 255 / w as u32) as u8, (y * 255 / h as u32) as u8, ((x ^ y) & 0xff) as u8]);
    } }
    let mut out = vec![];
    let mut e = jpeg_encoder::Encoder::new(&mut out, 85);
    e.set_progressive(progressive);
    e.encode(&rgb, w, h, jpeg_encoder::ColorType::Rgb).unwrap();
    out
}

#[test]
fn jpeg_fit_and_peak_ram_12mp() {
    let j = photo(4000, 3000, false); // 12 MP phone photo
    let base = CUR.load(Relaxed);
    PEAK.store(base, Relaxed);
    let t = std::time::Instant::now();
    let img = decode(&j, Target::Fit(400, 240)).unwrap();
    let peak = PEAK.load(Relaxed) - base;
    eprintln!("12MP jpeg ({} KB) -> {}x{} in {:?}, peak heap above input {} KB", j.len() / 1024, img.w, img.h, t.elapsed(), peak / 1024);
    assert_eq!((img.w, img.h), (320, 240));
    assert!(peak < 4 << 20, "peak {peak}");
    // gradient survives: left-top is dark red-ish, right is red
    assert!(img.data[(0 * 320 + 319) * 3] > 240 && img.data[0] < 8);
}

#[test]
fn jpeg_cover_thumb_and_small() {
    let t = decode(&photo(1600, 900, false), Target::Cover(64, 64)).unwrap();
    assert_eq!((t.w, t.h, t.data.len()), (64, 64, 64 * 64 * 3));
    let s = decode(&photo(100, 50, false), Target::Fit(400, 240)).unwrap();
    assert_eq!((s.w, s.h), (100, 50)); // no upscale
}

#[test]
fn caps() {
    assert_eq!(decode(&photo(2000, 1500, true), Target::Fit(400, 240)).err(), Some(Error::TooManyPixels(2000, 1500)));
    assert!(decode(&photo(1000, 1000, true), Target::Fit(400, 240)).is_ok());
    assert!(matches!(decode(&photo(5000, 4000, false), Target::Fit(400, 240)), Err(Error::TooManyPixels(..))));
    assert_eq!(decode(b"GIF89a....", Target::Fit(1, 1)).err(), Some(Error::Unsupported("gif")));
    assert!(decode(&[0xFF, 0xD8, 1, 2, 3], Target::Fit(1, 1)).is_err());
}

fn png(w: u32, h: u32, ct: png::ColorType) -> Vec<u8> {
    let n = ct.samples();
    let mut raw = vec![];
    for y in 0..h { for x in 0..w { for c in 0..n { raw.push(match c { 3 => 128, 0 => (x * 255 / w) as u8, 1 => (y * 255 / h) as u8, _ => 7 }); } } }
    let mut out = vec![];
    let mut e = png::Encoder::new(&mut out, w, h);
    e.set_color(ct); e.set_depth(png::BitDepth::Eight);
    e.write_header().unwrap().write_image_data(&raw).unwrap();
    out
}

#[test]
fn png_variants() {
    for ct in [png::ColorType::Rgb, png::ColorType::Rgba, png::ColorType::Grayscale, png::ColorType::GrayscaleAlpha] {
        let i = decode(&png(1200, 800, ct), Target::Fit(400, 240)).unwrap();
        assert_eq!((i.w, i.h), (360, 240), "{ct:?}");
    }
    // Adam7 fixture made with ImageMagick: 960k px, under the buffered cap
    let i = decode(include_bytes!("interlaced_1200x800.png"), Target::Fit(400, 240)).unwrap();
    assert_eq!((i.w, i.h), (360, 240));
    assert!(i.data[0] > 200 && i.data[2] < 60); // red -> blue gradient direction
    let i = decode(&png(300, 300, png::ColorType::Rgb), Target::Fit(400, 240)).unwrap();
    assert_eq!((i.w, i.h), (240, 240)); // 300x300 fits 240 high: scaled down
    assert_eq!(i.data.len(), 240 * 240 * 3);
    assert!(matches!(decode(&png(4100, 4100, png::ColorType::Grayscale), Target::Fit(400, 240)), Err(Error::TooManyPixels(..))));
}

#[test]
fn end_to_end() {
    let j = photo(800, 600, false);
    let mut blob = encrypt(&[j.clone(), vec![0; 100]].concat(), &KEY, [1; 16]);
    let d = digest(&blob);
    decrypt_in_place(&mut blob, &KEY, &d, j.len() as u32).unwrap();
    assert_eq!(blob, j);
}

// ---- WebP (fixtures made with PIL/libwebp: gradient 96x64 lossy+lossless, 128x128 sticker lossy+lossless with alpha, 2-frame animation) ----
const W_LOSSY: &[u8] = include_bytes!("fixtures/lossy.webp");
const W_LOSSLESS: &[u8] = include_bytes!("fixtures/lossless.webp");
const W_ST_LOSSY: &[u8] = include_bytes!("fixtures/sticker_lossy_alpha.webp");
const W_ST_LOSSLESS: &[u8] = include_bytes!("fixtures/sticker_lossless_alpha.webp");
const W_ANIM: &[u8] = include_bytes!("fixtures/anim.webp");
const ST_REF: &[u8] = include_bytes!("fixtures/sticker_ref.png"); // the RGBA source of both sticker fixtures

fn ref_over(bg: [u8; 3]) -> Rgb { decode_over(ST_REF, Target::Fit(400, 240), bg).unwrap() }

#[test]
fn webp_lossless_alpha_is_exact_and_composited_over_bg() {
    for bg in [BG, [0x45, 0x47, 0x5a]] {
        let i = decode_over(W_ST_LOSSLESS, Target::Fit(400, 240), bg).unwrap();
        assert_eq!((i.w, i.h), (128, 128));
        assert_eq!(i.data, ref_over(bg).data); // identical to the PNG original
        assert_eq!(&i.data[..3], &bg); // transparent corner = background colour
    }
    // no alpha: plain RGB lossless, and the default `decode` equals `decode_over(BG)`
    let g = decode(W_LOSSLESS, Target::Fit(400, 240)).unwrap();
    assert_eq!((g.w, g.h), (96, 64));
    assert_eq!(&g.data[(63 * 96 + 95) * 3..][..3], &[(95 * 255 / 96) as u8, (63 * 255 / 64) as u8, (95 ^ 63) as u8]);
    assert_eq!(decode(W_ST_LOSSLESS, Target::Fit(96, 96)).unwrap().data, decode_over(W_ST_LOSSLESS, Target::Fit(96, 96), BG).unwrap().data);
}

#[test]
fn webp_lossy_close_to_original() {
    let g = decode(W_LOSSY, Target::Fit(400, 240)).unwrap();
    assert_eq!((g.w, g.h), (96, 64));
    let exact = decode(W_LOSSLESS, Target::Fit(400, 240)).unwrap();
    let mean = g.data.iter().zip(&exact.data).map(|(a, b)| (*a as i32 - *b as i32).unsigned_abs() as u64).sum::<u64>() as f64 / g.data.len() as f64;
    assert!(mean < 12.0, "mean abs error {mean}");
    // lossy + alpha: the opaque centre is yellow-ish, the corner is the background
    let s = decode_over(W_ST_LOSSY, Target::Fit(400, 240), [10, 20, 30]).unwrap();
    assert_eq!(&s.data[..3], &[10, 20, 30]);
    let c = &s.data[(64 * 128 + 64) * 3..][..3];
    assert!(c[0] > 200 && c[1] > 150 && c[2] < 120, "{c:?}");
    let sc = decode(W_ST_LOSSY, Target::Fit(96, 96)).unwrap(); // sticker size in the chat
    assert_eq!((sc.w, sc.h), (96, 96));
}

#[test]
fn webp_animated_shows_first_frame() {
    let a = decode(W_ANIM, Target::Fit(400, 240)).unwrap();
    assert_eq!((a.w, a.h), (64, 64));
    // frame 0 = unrotated smiley: bit-identical to the same drawing decoded as a still... compare to its own centre pixel
    let c = &a.data[(32 * 64 + 32) * 3..][..3];
    assert!(c[0] > 200 && c[1] > 150, "{c:?}");
    assert_eq!(&a.data[..3], &BG);
}

#[test]
fn webp_caps_and_hostile_headers() {
    // VP8L header only: signature 0x2f, 14-bit w-1/h-1 = 16383 -> 16384x16384 declared, no payload
    let mut b = b"RIFF".to_vec(); b.extend(&26u32.to_le_bytes()); b.extend(b"WEBPVP8L"); b.extend(&5u32.to_le_bytes());
    let bits: u32 = 16383 | 16383 << 14;
    b.push(0x2f); b.extend(&bits.to_le_bytes()); b.push(0);
    assert!(matches!(decode(&b, Target::Fit(400, 240)), Err(Error::TooManyPixels(16384, 16384))), "{:?}", decode(&b, Target::Fit(400, 240)).err());
    // VP8X canvas 4x4 wrapping a VP8 frame whose OWN header says 16383x16383: the canvas cap passes, the frame cap must refuse (was ~268 MB alloc -> abort)
    let mut vp8x = vec![0u8; 10]; vp8x[4] = 3; vp8x[7] = 3; // canvas width-1 = 3, height-1 = 3 (24-bit LE each)
    let mut frame = vec![0x10, 0x05, 0x00, 0x9d, 0x01, 0x2a]; frame.extend(&16383u16.to_le_bytes()); frame.extend(&16383u16.to_le_bytes());
    frame.extend(vec![0u8; 100]); // first partition (16 bytes) + more, so the header gets as far as the buffer allocations
    let mut h = b"WEBP".to_vec();
    h.extend(b"VP8X"); h.extend(&10u32.to_le_bytes()); h.extend(&vp8x);
    h.extend(b"VP8 "); h.extend(&(frame.len() as u32).to_le_bytes()); h.extend(&frame); if frame.len() % 2 == 1 { h.push(0); }
    let mut w = b"RIFF".to_vec(); w.extend(&(h.len() as u32).to_le_bytes()); w.extend(&h);
    assert!(decode(&w, Target::Fit(96, 96)).is_err(), "frame header beyond the pixel cap must be refused, not allocated");
    // truncated container, wrong sub-magic, RIFF that is not WebP
    assert!(decode(&W_LOSSY[..20], Target::Fit(1, 1)).is_err());
    assert!(decode(b"RIFF\x04\0\0\0WAVEfmt ", Target::Fit(1, 1)).is_err());
    assert!(decode(b"RIFF\x04\0\0\0WEBP", Target::Fit(1, 1)).is_err());
    // input cap
    let mut big = W_LOSSY.to_vec(); big.resize((4 << 20) + 1, 0);
    assert_eq!(decode(&big, Target::Fit(1, 1)).err(), Some(Error::TooLarge));
}

fn xorshift(x: &mut u32) -> u32 { *x ^= *x << 13; *x ^= *x >> 17; *x ^= *x << 5; *x }

#[test]
fn webp_fuzz_never_panics_or_balloons() {
    let mut x = 0x9e37_79b9u32;
    let mut total = 0usize;
    let mut worst = 0;
    for src in [W_LOSSY, W_LOSSLESS, W_ST_LOSSY, W_ST_LOSSLESS, W_ANIM] {
        let mut cases: Vec<Vec<u8>> = (0..src.len()).step_by(3).map(|n| src[..n].to_vec()).collect(); // truncations
        for i in 0..src.len() { for bit in [0u8, 3, 7] { let mut v = src.to_vec(); v[i] ^= 1 << bit; cases.push(v); } } // single-bit flips
        for _ in 0..1500 { // multi-byte garbage, 0xFFFFFFFF / 0 written over u32 fields
            let mut v = src.to_vec();
            for _ in 0..1 + xorshift(&mut x) % 4 { let i = xorshift(&mut x) as usize % v.len(); v[i] = xorshift(&mut x) as u8; }
            if xorshift(&mut x) % 3 == 0 { let i = xorshift(&mut x) as usize % (v.len() - 4); v[i..i + 4].copy_from_slice(&[[0xff; 4], [0; 4], [0xff, 0xff, 0xff, 0x7f]][(x % 3) as usize]); }
            cases.push(v);
        }
        for v in cases {
            let (t, b0) = (std::time::Instant::now(), CUR.load(Relaxed));
            PEAK.store(b0, Relaxed);
            let r = std::panic::catch_unwind(|| decode(&v, Target::Fit(96, 96)));
            worst = worst.max(PEAK.load(Relaxed) - b0);
            assert!(r.is_ok(), "panic on {} bytes (head {:02x?})", v.len(), &v[..v.len().min(40)]);
            assert!(t.elapsed().as_secs() < 5, "slow input");
            total += 1;
        }
    }
    eprintln!("webp fuzz: {total} cases, worst per-decode peak heap {} KB", worst / 1024);
    assert!(worst < 12 << 20, "peak {worst}");
}

#[test]
fn apng_sticker_shows_its_default_frame_and_headers_give_the_real_size() {
    const APNG: &[u8] = include_bytes!("fixtures/sticker_apng.png"); // 2 frames: yellow disc, then a small blue one
    let i = decode_over(APNG, Target::Fit(96, 96), [1, 2, 3]).unwrap();
    assert_eq!((i.w, i.h), (64, 64));
    let c = &i.data[(32 * 64 + 32) * 3..][..3];
    assert!(c[0] > 200 && c[1] > 150 && c[2] < 100, "frame 0 (yellow) expected, got {c:?}");
    assert_eq!(&i.data[..3], &[1, 2, 3]);
    // E3: dimensions come from the file's own header
    assert_eq!(dimensions(APNG).unwrap(), (64, 64));
    assert_eq!(dimensions(W_ST_LOSSY).unwrap(), (128, 128));
    assert_eq!(dimensions(&photo(300, 200, false)).unwrap(), (300, 200));
    assert!(dimensions(b"GIF89a").is_err() && dimensions(&[0xFF, 0xD8, 1]).is_err() && dimensions(&W_LOSSY[..14]).is_err());
}
