//! `cargo 3ds build --release --features ui-demo` -> tresigma-ui.3dsx: mock-data UI with a scripted
//! input playback that dumps raw framebuffer snapshots to sdmc:/3ds/tresigma/ui/ (docs/screens come from these).
#[path = "mod.rs"]
mod ui;
use ctru::prelude::*;
use ctru::services::gfx::Screen;
use ui::{backend::Mock, App};
use std::io::Write;

enum Ev { Key(KeyPad), Tap(i32, i32), Snap(&'static str) }
use Ev::*;

fn script() -> Vec<(u32, Ev)> {
    let k = |f, ev| (f, ev);
    let mut s = vec![
        k(30, Snap("1_link")),
        k(100, Snap("2_list")),
        k(110, Key(KeyPad::DPAD_DOWN)), k(115, Key(KeyPad::DPAD_DOWN)), k(125, Snap("2b_list_sel")),
        k(130, Key(KeyPad::DPAD_UP)), k(135, Key(KeyPad::DPAD_UP)),
        k(140, Tap(100, 20)), // tap the first row on the bottom screen
        k(150, Snap("3_chat")),
        k(155, Key(KeyPad::L)), k(165, Snap("3b_chat_scrolled")),
        k(170, Key(KeyPad::R)),
        k(180, Snap("3c_chat_compose")),
        k(185, Tap(240, 104)), // "Escribir"
    ];
    // Shift H o l a space ñ á
    let taps = [(24, 187), (192, 155), (272, 123), (288, 155), (32, 155), (150, 219), (208, 91), (16, 91)];
    for (i, (x, y)) in taps.iter().enumerate() { s.push(k(195 + i as u32 * 8, Tap(*x, *y))); }
    s.push(k(270, Snap("4_keyboard")));
    s.push(k(275, Tap(24, 187))); // shift on
    s.push(k(283, Snap("4b_keyboard_shift")));
    s.push(k(288, Tap(20, 219))); // 123 layer
    s.push(k(296, Snap("4c_keyboard_sym")));
    s.push(k(300, Tap(20, 219)));
    s.push(k(306, Tap(290, 219))); // Enviar
    s.push(k(320, Snap("5_chat_sent")));
    s.push(k(325, Key(KeyPad::B)));
    s.push(k(340, Snap("6_list_after")));
    s
}

fn heap() -> (i32, u32) {
    extern "C" { fn mallinfo() -> [i32; 10]; fn linearSpaceFree() -> u32; }
    unsafe { (mallinfo()[7] / 1024, linearSpaceFree() / 1024) }
}

fn dump(gfx: &Gfx, name: &str) {
    let _ = std::fs::create_dir_all("sdmc:/3ds/tresigma/ui");
    let (mut t, mut b) = (gfx.top_screen.borrow_mut(), gfx.bottom_screen.borrow_mut());
    let (ft, fb) = (t.raw_framebuffer(), b.raw_framebuffer());
    for (suf, w, p) in [("top", 400, ft.ptr), ("bot", 320, fb.ptr)] {
        let buf = unsafe { std::slice::from_raw_parts(p, w * 240 * 3) };
        if let Ok(mut f) = std::fs::File::create(format!("sdmc:/3ds/tresigma/ui/{name}_{suf}.raw")) { let _ = f.write_all(buf); }
    }
}

fn main() {
    let gfx = Gfx::new().unwrap();
    let mut hid = Hid::new().unwrap();
    let mut app = App::new(Mock::new());
    let (script, mut frame, mut hold) = (script(), 0u32, 0u32);
    let mut touch = (0, 0);
    let mut min_free = u32::MAX;
    let mut peak = 0;
    loop {
        gfx.wait_for_vblank();
        let mut inp = ui::read_input(&mut hid);
        let mut snap = None;
        for (f, ev) in &script {
            if *f != frame { continue; }
            match ev {
                Key(k) => { inp.down |= *k; inp.held |= *k; }
                Tap(x, y) => { touch = (*x, *y); hold = 3; inp.tdown = true; }
                Snap(n) => snap = Some(*n),
            }
        }
        if hold > 0 { hold -= 1; inp.touch = Some(touch); inp.held |= KeyPad::TOUCH; }
        frame += 1;
        if !app.update(&inp) { break; }
        let (h, l) = heap();
        peak = peak.max(h); min_free = min_free.min(l);
        if let Some(n) = snap {
            app.dirty = 1;
            ui::with_canvas(&gfx.top_screen, |t| ui::with_canvas(&gfx.bottom_screen, |b| app.draw(t, b)));
            dump(&gfx, n);
            if n.starts_with('6') { let _ = std::fs::write("sdmc:/3ds/tresigma/ui/heap.txt", format!("heap peak {peak}K linear free min {min_free}K\n")); }
        }
        ui::present(&mut app, &gfx);
    }
}
