//! Offline demo: decrypts two embedded encrypted attachments (4MP JPEG, PNG), decodes to the 400x240 top
//! screen and 64x64 thumbnails, prints timing + peak Rust heap on the bottom screen and dumps both
//! framebuffers to sdmc:/3ds/tresigma/media/*.raw (col-major BGR) for host-side screenshots.
use ctru::prelude::*;
use ctru::services::gfx::Screen;
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;
use tresigma_media::*;

struct Count;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static LAST: AtomicUsize = AtomicUsize::new(0);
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

// Pointer fields as a Signal AttachmentPointer would carry them (see examples/mkasset.rs).
struct Ptr { blob: &'static [u8], size: u32, digest: [u8; 32] }
const PHOTO: Ptr = Ptr { blob: include_bytes!("../assets/photo.enc"), size: 1520761,
    digest: [19, 233, 56, 114, 81, 96, 120, 215, 16, 133, 193, 136, 66, 216, 144, 52, 44, 225, 94, 202, 122, 197, 68, 98, 94, 172, 16, 137, 86, 65, 216, 198] };
const SHOT: Ptr = Ptr { blob: include_bytes!("../assets/shot.enc"), size: 5566,
    digest: [211, 50, 179, 62, 233, 156, 47, 60, 48, 135, 216, 155, 103, 236, 124, 74, 83, 5, 104, 155, 1, 63, 25, 205, 128, 85, 158, 70, 71, 161, 174, 239] };

fn key() -> Vec<u8> { (0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect() }

mod demo_ui { pub mod font_data; pub mod gfx; } // copy of tresigma's software canvas + font (read-only reuse)
use demo_ui::gfx::Canvas;
extern "C" { fn gfxFlushBuffers(); fn gfxSwapBuffers(); }

fn with<T: Screen>(s: &std::cell::RefCell<T>, f: impl FnOnce(&mut Canvas)) {
    let mut scr = s.borrow_mut();
    let fb = scr.raw_framebuffer();
    f(&mut Canvas::new(unsafe { std::slice::from_raw_parts_mut(fb.ptr, fb.width * fb.height * 3) }, fb.height as i32));
}
/// Paint both screens into both buffers (double buffering), leaving them identical, then dump to sdmc.
fn show(gfx: &Gfx, imgs: &[(&Rgb, usize, usize)], lines: &[String], name: &str) {
    for _ in 0..2 {
        with(&gfx.top_screen, |c| {
            c.clear([30, 30, 46]);
            for (img, x0, y0) in imgs { for y in 0..img.h as usize { for x in 0..img.w as usize {
                let s = (y * img.w as usize + x) * 3;
                c.fill((x0 + x) as i32, (y0 + y) as i32, 1, 1, [img.data[s], img.data[s + 1], img.data[s + 2]]);
            } } }
        });
        with(&gfx.bottom_screen, |c| {
            c.clear([30, 30, 46]);
            for (i, l) in lines.iter().enumerate() { c.text(6, 4 + i as i32 * 17, l, [205, 214, 244]); }
        });
        unsafe { gfxFlushBuffers(); gfxSwapBuffers(); }
        gfx.wait_for_vblank();
    }
    let _ = std::fs::create_dir_all("sdmc:/3ds/tresigma/media");
    let (mut t, mut b) = (gfx.top_screen.borrow_mut(), gfx.bottom_screen.borrow_mut());
    for (suf, w, p) in [("top", 400, t.raw_framebuffer().ptr), ("bot", 320, b.raw_framebuffer().ptr)] {
        let buf = unsafe { std::slice::from_raw_parts(p, w * 240 * 3) };
        if let Ok(mut f) = std::fs::File::create(format!("sdmc:/3ds/tresigma/media/{name}_{suf}.raw")) { let _ = f.write_all(buf); }
    }
}

/// Download-equivalent buffer -> verify -> decrypt -> decode. Returns (image, decrypt_ms, decode_ms, peak_kb).
fn run(p: &Ptr, t: Target) -> Result<(Rgb, u128, u128, usize), Error> {
    let base = CUR.load(Relaxed);
    PEAK.store(base, Relaxed);
    let t0 = Instant::now();
    let mut buf = p.blob.to_vec(); // stands in for the CDN response body
    decrypt_in_place(&mut buf, &key(), &p.digest, p.size)?;
    let t1 = Instant::now();
    LAST.store((PEAK.load(Relaxed) - base) / 1024, Relaxed);
    let img = decode(&buf, t)?;
    Ok((img, (t1 - t0).as_millis(), t1.elapsed().as_millis(), (PEAK.load(Relaxed) - base) / 1024))
}

fn main() {
    let gfx = Gfx::new().unwrap();
    let mut hid = Hid::new().unwrap();
    let mut lines = vec!["tresigma-media demo (offline)".to_string()];
    let mut thumbs = vec![];
    let mut photo = None;
    let mut shot = None;
    for (n, (name, p)) in [("jpeg 4MP 2304x1728", &PHOTO), ("png 800x480", &SHOT)].into_iter().enumerate() {
        match run(p, Target::Fit(400, 240)) {
            Ok((img, d, e, kb)) => {
                lines.push(format!("{name}: {}KB encrypted", p.blob.len() / 1024));
                lines.push(format!("  decrypt {d} ms, decode {e} ms"));
                lines.push(format!("  -> {}x{}, peak heap {kb} KB (decrypt {})", img.w, img.h, LAST.load(Relaxed)));
                if n == 0 { photo = Some(img) } else { shot = Some(img) }
            }
            Err(e) => lines.push(format!("{name} ERR {e}")),
        }
        if let Ok((t, ..)) = run(p, Target::Cover(64, 64)) { thumbs.push(t); }
    }
    let mut bad = PHOTO.blob[..4096].to_vec();
    bad[100] ^= 1;
    lines.push(format!("tampered blob -> {:?}", decrypt_in_place(&mut bad, &key(), &PHOTO.digest, 10).err()));
    lines.push("START: exit".into());
    let c = |i: &Rgb| ((400 - i.w as usize) / 2, (240 - i.h as usize) / 2);
    if let Some(i) = &photo { let (x, y) = c(i); show(&gfx, &[(i, x, y)], &lines, "s0"); }
    for _ in 0..60 { gfx.wait_for_vblank(); }
    if let Some(i) = &shot { let (x, y) = c(i); show(&gfx, &[(i, x, y)], &lines, "s1"); }
    for _ in 0..60 { gfx.wait_for_vblank(); }
    let tl: Vec<_> = thumbs.iter().enumerate().map(|(i, t)| (t, 100 + i * 120, 88)).collect();
    show(&gfx, &tl, &lines, "s2");
    for _ in 0..1200 { gfx.wait_for_vblank(); hid.scan_input(); if hid.keys_down().contains(KeyPad::START) { break; } }
}
