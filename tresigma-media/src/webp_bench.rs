//! WebP decode benchmark for the 3DS (run in Azahar): per image, best-of-3 decode time (guest ticks) and peak Rust heap above the input.
//! Writes sdmc:/3ds/tresigma/media/webp_bench.txt. `cargo +nightly 3ds build --release --features demo --bin webp-bench`
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;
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

fn main() {
    let _apt = ctru::services::apt::Apt::new().unwrap(); // links the ctru runtime (getrandom shim) that std needs
    let imgs: [(&str, &[u8]); 8] = [
        ("avatar 640x640 lossy", include_bytes!("../assets/webp/avatar_640_lossy.webp")),
        ("photo 1024x1024 lossy (cap)", include_bytes!("../assets/webp/photo_1024_lossy.webp")),
        ("sticker 512 lossy+alpha", include_bytes!("../assets/webp/sticker_512_lossy_alpha.webp")),
        ("sticker 512 lossless+alpha", include_bytes!("../assets/webp/sticker_512_lossless_alpha.webp")),
        ("sticker 128 lossy+alpha", include_bytes!("../tests/fixtures/sticker_lossy_alpha.webp")),
        ("sticker 128 lossless+alpha", include_bytes!("../tests/fixtures/sticker_lossless_alpha.webp")),
        ("animated 64 lossless", include_bytes!("../tests/fixtures/anim.webp")),
        ("gradient 96x64 lossy", include_bytes!("../tests/fixtures/lossy.webp")),
    ];
    let _ = std::fs::create_dir_all("sdmc:/3ds/tresigma/media");
    let mut out = String::new();
    for (name, d) in imgs {
        for (tn, t) in [("Fit96", Target::Fit(96, 96)), ("Cover64", Target::Cover(64, 64))] {
            let (mut best, mut peak, mut res) = (u128::MAX, 0, String::new());
            for _ in 0..3 {
                let base = CUR.load(Relaxed);
                PEAK.store(base, Relaxed);
                let t0 = Instant::now();
                let r = decode_over(d, t, BG);
                let us = t0.elapsed().as_micros();
                peak = PEAK.load(Relaxed) - base;
                res = match &r { Ok(i) => format!("{}x{}", i.w, i.h), Err(e) => format!("ERR {e}") };
                best = best.min(us);
            }
            out += &format!("{name} ({} B) {tn}: {res} best-of-3 {} ms, peak heap above input {} KB\n", d.len(), best / 1000, peak / 1024);
        }
    }
    print!("{out}");
    if let Ok(mut f) = std::fs::File::create("sdmc:/3ds/tresigma/media/webp_bench.txt") { let _ = f.write_all(out.as_bytes()); }
}
