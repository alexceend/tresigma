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
