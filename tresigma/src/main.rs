//! tresigma: one app. No account.json -> link screen (provisioning websocket + QR) -> conversation list/chat.
//! Release builds contain no simulation code; `--features sim-primary` replaces the phone and chat.signal.org with in-process fakes
//! (state in sdmc:/3ds/tresigma-sim, wiped at start) and plays a scripted session that dumps screenshots.
mod net;
mod real;
mod ui;

use ctru::prelude::*;
use real::RealBackend;

#[cfg(not(feature = "sim-primary"))]
const DIR: &str = "sdmc:/3ds/tresigma";
#[cfg(feature = "sim-primary")]
const DIR: &str = "sdmc:/3ds/tresigma-sim";

fn main() {
    let gfx = Gfx::new().unwrap();
    let mut hid = Hid::new().unwrap();
    let _soc = Soc::new();
    #[cfg(feature = "sim-primary")]
    let _ = std::fs::remove_dir_all(DIR);
    let _ = std::fs::create_dir("sdmc:/3ds");
    let _ = std::fs::create_dir(DIR);
    let be = RealBackend::new(DIR);
    #[cfg(not(feature = "sim-primary"))]
    ui::run(&gfx, &mut hid, be);
    #[cfg(feature = "sim-primary")]
    simdemo::run(&gfx, &mut hid, be);
    unsafe { net::ts_close() };
}

/// Scripted run of the whole loop against the fakes; stages advance on app state, not frame numbers
/// (link timing depends on the live provisioning socket). Snapshots: raw framebuffers in DIR/ui/.
#[cfg(feature = "sim-primary")]
mod simdemo {
    use super::*;
    use crate::ui::{self, backend::Backend, App};
    use ctru::services::gfx::Screen;
    use std::io::Write;

    fn heap() -> (i32, u32) {
        #[allow(improper_ctypes)]
        extern "C" { fn mallinfo() -> [i32; 10]; fn linearSpaceFree() -> u32; }
        unsafe { (mallinfo()[7] / 1024, linearSpaceFree() / 1024) }
    }
    fn dump(gfx: &Gfx, name: &str) {
        let _ = std::fs::create_dir_all(format!("{DIR}/ui"));
        let (mut t, mut b) = (gfx.top_screen.borrow_mut(), gfx.bottom_screen.borrow_mut());
        let (ft, fb) = (t.raw_framebuffer(), b.raw_framebuffer());
        for (suf, w, p) in [("top", 400, ft.ptr), ("bot", 320, fb.ptr)] {
            let buf = unsafe { std::slice::from_raw_parts(p, w * 240 * 3) };
            if let Ok(mut f) = std::fs::File::create(format!("{DIR}/ui/{name}_{suf}.raw")) { let _ = f.write_all(buf); }
        }
    }
    fn log(s: &str) {
        let _ = std::fs::create_dir_all(format!("{DIR}/ui"));
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(format!("{DIR}/ui/log.txt")) { let _ = writeln!(f, "{s}"); }
    }

    pub fn run(gfx: &Gfx, hid: &mut Hid, be: RealBackend) {
        let mut app = App::new(be);
        let (mut stage, mut sf, mut frames, mut hold, mut touch) = (0u32, 0u32, 0u32, 0u32, (0, 0));
        let (mut peak, mut min_free) = (0, u32::MAX);
        let mut last_url = None;
        // "Hola ñá": shift H o l a space ñ á (key centres of the touch keyboard), then Enviar
        let taps = [(24, 187), (192, 155), (272, 123), (288, 155), (32, 155), (150, 219), (208, 91), (16, 91)];
        loop {
            gfx.wait_for_vblank();
            let mut inp = ui::read_input(hid);
            let mut snap = None;
            let mut tap = None;
            sf += 1;
            frames += 1;
            let threads = app.be.list_threads();
            let url = app.be.link_url();
            if url != last_url { log(&format!("frame {frames}: link url {}", if url.is_some() { "new QR" } else { "cleared" })); last_url = url; }
            match stage {
                0 if app.be.link_url().is_some() && sf > 20 => { snap = Some("1_link"); stage = 1; sf = 0; }
                1 if app.scr == ui::Scr::List && !threads.is_empty() && sf > 20 => { snap = Some("2_list"); stage = 2; sf = 0; }
                2 if sf == 10 => { tap = Some((100, 20)); } // first row
                2 if sf == 30 => { snap = Some("3_chat_incoming"); tap = Some((240, 104)); } // Escribir
                2 if (40..40 + taps.len() as u32 * 8).contains(&sf) && (sf - 40) % 8 == 0 => { tap = Some(taps[((sf - 40) / 8) as usize]); }
                2 if sf == 120 => { snap = Some("4_keyboard"); }
                2 if sf == 130 => { tap = Some((290, 219)); stage = 3; sf = 0; } // Enviar
                3 if sf > 10 && app.be.status().starts_with("No enviado") => { log("send failed"); break; }
                3 if app.be.messages(1).len() >= 3 && sf > 30 => { snap = Some("5_chat_sent_received"); stage = 4; sf = 0; }
                4 if sf == 5 => { app.be.sim_call(0); stage = 5; sf = 0; } // Bob rings: auto-declined
                5 if app.toast.is_some() && app.be.messages(1).len() >= 4 && sf > 10 => { snap = Some("6_call_toast"); stage = 6; sf = 0; }
                6 if sf == 5 => { app.be.sim_call(1); } // phone syncs a missed call
                6 if app.be.messages(1).len() >= 5 && app.toast.is_none() && sf > 20 => { snap = Some("7_call_history"); stage = 7; sf = 0; }
                7 if sf == 5 => { tap = Some((160, 210)); } // Atras
                7 if sf == 25 => { snap = Some("8_list_call"); stage = 8; sf = 0; }
                8 if sf == 20 => { break; }
                _ => {}
            }
            if let Some(t) = tap { touch = t; hold = 3; inp.tdown = true; }
            if hold > 0 { hold -= 1; inp.touch = Some(touch); inp.held |= KeyPad::TOUCH; }
            if frames > 60 * 240 { log(&format!("timeout in stage {stage}; status {}", app.be.status())); break; }
            if !app.update(&inp) { break; }
            let (h, l) = heap();
            peak = peak.max(h);
            min_free = min_free.min(l);
            if let Some(n) = snap {
                app.dirty = 1;
                ui::with_canvas(&gfx.top_screen, |t| ui::with_canvas(&gfx.bottom_screen, |b| app.draw(t, b)));
                dump(gfx, n);
                log(&format!("snap {n} frame {frames} status '{}' threads {}", app.be.status(), threads.len()));
            }
            ui::present(&mut app, gfx);
        }
        let msgs = app.be.messages(1);
        log(&format!("DONE stage {stage} frames {frames} msgs {} heap peak {peak}K linear free min {min_free}K", msgs.len()));
        for m in &msgs { log(&format!("  {} {}", if m.from_me { "me " } else { "bob" }, m.text)); }
    }
}
