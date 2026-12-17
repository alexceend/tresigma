//! `cargo run --release --example peak -- file.jpg` : host-side peak heap of decode().
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
struct C; static CUR: AtomicUsize = AtomicUsize::new(0); static PEAK: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for C {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { let c = CUR.fetch_add(l.size(), Relaxed) + l.size(); PEAK.fetch_max(c, Relaxed); System.alloc(l) }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { CUR.fetch_sub(l.size(), Relaxed); System.dealloc(p, l) }
}
#[global_allocator] static A: C = C;
fn main() {
    let d = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    for t in [tresigma_media::Target::Fit(400, 240), tresigma_media::Target::Cover(64, 64)] {
        let base = CUR.load(Relaxed); PEAK.store(base, Relaxed);
        let t0 = std::time::Instant::now();
        let i = tresigma_media::decode(&d, t).unwrap();
        println!("{}x{} {:?} peak above input {} KB", i.w, i.h, t0.elapsed(), (PEAK.load(Relaxed) - base) / 1024);
    }
}
