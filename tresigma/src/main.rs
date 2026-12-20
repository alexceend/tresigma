//! tresigma: one app. No account.json -> link screen (provisioning websocket + QR) -> conversation list/chat.
//! Release builds contain no simulation code; `--features sim-primary` replaces the phone and chat.signal.org with in-process fakes
//! (state in sdmc:/3ds/tresigma-sim, wiped at start) and plays a scripted session that dumps screenshots.
#![feature(allocator_api)]
mod audio;
mod bgfs;
mod media;
mod net;
mod real;
mod ui;
mod voice;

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

    extern "C" { fn APT_CheckNew3DS(out: *mut bool) -> i32; }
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
    fn att_text(s: &ui::backend::AttStatus) -> String {
        use ui::backend::AttStatus::*;
        match s { Idle => "idle".into(), Busy(t) | Err(t) => t.clone(), Image(i) => format!("image {}x{}", i.w, i.h), Audio { paused, pos_ms, .. } => format!("audio paused={paused} pos={}s", pos_ms / 1000) }
    }
    /// Receipt state of our newest message in thread 1 (Bob).
    fn last_state(app: &App<RealBackend>) -> Option<u8> { app.be.messages(1).iter().rev().find(|m| m.from_me && !m.call).map(|m| m.state) }
    fn log(s: &str) {
        let _ = std::fs::create_dir_all(format!("{DIR}/ui"));
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(format!("{DIR}/ui/log.txt")) { let _ = writeln!(f, "{s}"); }
    }

    pub fn run(gfx: &Gfx, hid: &mut Hid, be: RealBackend) {
        let mut app = App::new(be);
        let (mut stage, mut sf, mut frames, mut hold, mut touch) = (100u32, 0u32, 0u32, 0u32, (0, 0));
        ui::install_apt_hook();
        let mut new3ds = false;
        let r = unsafe { APT_CheckNew3DS(&mut new3ds) };
        log(&format!("APT_CheckNew3DS rc={r} new3ds={new3ds}"));
        // Argon2id calibration in guest time (Instant = svcGetSystemTick on the 3DS): picks KdfParams::DEFAULT.
        for (m, t) in [(1024, 1), (4096, 1), (4096, 3), (8192, 2)] {
            let t0 = std::time::Instant::now();
            let ok = tresigma_core::crypt::derive(b"calibration", &[7u8; 16], tresigma_core::crypt::KdfParams { m_kib: m, t }).is_ok();
            log(&format!("argon2id m={m}KiB t={t} ok={ok}: {} ms guest", t0.elapsed().as_millis()));
        }
        {
            // crypto hot-path timing in guest time (the opt-level experiment): X25519 agreements, an AEAD-ish pass, SHA-256 over 1 MiB
            use libsignal_protocol::KeyPair;
            use rand_core::TryRngCore; let mut rng = rand::rngs::OsRng.unwrap_err();
            let (a, b) = (KeyPair::generate(&mut rng), KeyPair::generate(&mut rng));
            let t0 = std::time::Instant::now();
            let mut acc = 0u8;
            for _ in 0..30 { acc ^= a.private_key.calculate_agreement(&b.public_key).unwrap()[0]; }
            log(&format!("bench x25519 agreement x30: {} ms guest ({acc})", t0.elapsed().as_millis()));
            let t0 = std::time::Instant::now();
            let sig = (0..10).map(|_| a.calculate_signature(&[7u8; 64], &mut rng).unwrap()).last().unwrap();
            let ok = (0..10).all(|_| a.public_key.verify_signature(&[7u8; 64], &sig));
            log(&format!("bench xeddsa sign+verify x10: {} ms guest ({ok})", t0.elapsed().as_millis()));
            let [pp, r, p, d] = tresigma_core::gtitle::bench();
            log(&format!("bench zkgroup group title: parse production params {pp} ms, credential receive {r} ms, presentation {p} ms, blob decrypt {d} ms guest"));
        }
        let mut pw_t0 = std::time::Instant::now();
        let mut n_msgs = 0;
        // passphrase keys: "qwertyuiop" and the wrong one "asdfghjkl" (key centres of the touch keyboard); Enter = (280, 219)
        let good: Vec<(i32, i32)> = (0..10).map(|i| (i * 32 + 15, 123)).collect();
        let bad: Vec<(i32, i32)> = (0..9).map(|i| (16 + i * 32 + 15, 155)).collect();
        let typ = |sf: u32, base: u32, keys: &[(i32, i32)]| -> Option<(i32, i32)> {
            (sf >= base && (sf - base) % 8 == 0 && ((sf - base) / 8) as usize <= keys.len()).then(|| keys.get(((sf - base) / 8) as usize).copied().unwrap_or((280, 219)))
        };
        let (mut peak, mut min_free) = (0, u32::MAX);
        let mut last_url = None;
        let mut last_att = String::new();
        let mut did = 0u32;
        fn snap_once(d: &mut u32, bit: u32) -> bool { let r = *d & bit == 0; *d |= bit; r }
        // "Hola ñá": shift H o l a space ñ á (key centres of the touch keyboard), then Enviar
        let taps = [(24, 187), (192, 155), (272, 123), (288, 155), (32, 155), (150, 219), (208, 91), (16, 91)];
        loop {
            gfx.wait_for_vblank();
            let mut inp = ui::read_input(hid);
            let mut snap = None;
            let mut tap = None;
            let mut press: Option<KeyPad> = None;
            sf += 1;
            frames += 1;
            let threads = app.be.list_threads();
            let url = app.be.link_url();
            if url != last_url { log(&format!("frame {frames}: link url {}", if url.is_some() { "new QR" } else { "cleared" })); last_url = url; }
            match stage {
                100 if sf > 10 && app.be.lock_state() != ui::backend::LockState::Open => { snap = Some("lock_1_setup"); stage = 101; sf = 0; }
                101 => { tap = typ(sf, 10, &good); if sf == 86 { snap = Some("lock_2_typed"); } if sf == 90 { stage = 102; sf = 0; } } // Enter is the 11th tap, at sf = 10 + 8*10
                102 if sf == 10 => { snap = Some("lock_3_confirm"); }
                102 => { tap = typ(sf, 20, &good); if sf == 100 { pw_t0 = std::time::Instant::now(); stage = 103; sf = 0; } }
                103 if app.be.lock_state() == ui::backend::LockState::Open => { log(&format!("setup passphrase + first unlock: {} ms guest", pw_t0.elapsed().as_millis())); stage = 0; sf = 0; }
                30 => { app.idle_limit = Some(std::time::Duration::from_secs(5)); n_msgs = app.be.messages(1).len(); log(&format!("idle test: limit 5 s, {n_msgs} msgs in thread")); stage = 31; sf = 0; }
                31 if app.be.lock_state() == ui::backend::LockState::Unlock => { log(&format!("auto-lock after idle (frame {frames}); app holds {} threads, chat open {}", app.thread_count(), app.chat_open())); snap = Some("lock_4_locked"); stage = 32; sf = 0; }
                32 => { tap = typ(sf, 10, &bad); if sf == 82 { stage = 33; sf = 0; } }
                33 if !app.lock_info().0 && !app.lock_info().1.is_empty() && sf > 10 => { log(&format!("wrong passphrase: '{}'", app.lock_info().1)); snap = Some("lock_5_wrong"); stage = 34; sf = 0; }
                34 => { tap = typ(sf, 10, &good); if sf == 90 { pw_t0 = std::time::Instant::now(); stage = 35; sf = 0; } }
                35 if app.be.lock_state() == ui::backend::LockState::Open => { log(&format!("unlock: {} ms guest", pw_t0.elapsed().as_millis())); app.idle_limit = Some(std::time::Duration::from_secs(300)); snap = Some("lock_6_unlocked"); stage = 36; sf = 0; }
                36 if sf == 20 => { tap = Some((100, 20)); }
                36 if sf == 50 => { log(&format!("after unlock: {} msgs in thread (was {n_msgs})", app.be.messages(1).len())); snap = Some("lock_7_chat_after_unlock"); }
                36 if sf == 62 => { press = Some(KeyPad::B); } // chat -> list
                36 if sf == 68 => { press = Some(KeyPad::Y); } // Account screen
                36 if sf == 76 => { snap = Some("account_1"); for l in app.be.storage_report() { log(&format!("storage: {l}")); } }
                36 if sf == 82 => { press = Some(KeyPad::X); }
                36 if sf == 90 => { snap = Some("account_2_confirm"); press = Some(KeyPad::X); } // unlink, keep chats
                36 if sf == 130 => { log(&format!("unlink: lock state locked={} ", app.be.lock_state() != ui::backend::LockState::Open)); break; }
                0 if app.be.link_url().is_some() && sf > 20 => { snap = Some("1_link"); stage = 1; sf = 0; }
                1 if app.scr == ui::Scr::List && !threads.is_empty() && sf > 20 => { snap = Some("2_list"); stage = 2; sf = 0; }
                2 if sf == 10 => { tap = Some((100, 20)); } // first row
                2 if sf == 30 => { snap = Some("3_chat_incoming"); tap = Some((150, 104)); } // Escribir
                2 if (40..40 + taps.len() as u32 * 8).contains(&sf) && (sf - 40) % 8 == 0 => { tap = Some(taps[((sf - 40) / 8) as usize]); }
                2 if sf == 120 => { snap = Some("4_keyboard"); }
                2 if sf == 130 => { tap = Some((290, 219)); stage = 3; sf = 0; } // Enviar
                3 if sf > 10 && app.be.status().starts_with("No enviado") => { log("send failed"); break; }
                3 if app.be.messages(1).len() >= 5 && sf > 30 => { snap = Some("5_chat_sent_received"); stage = 4; sf = 0; }
                4 if sf == 10 => { snap = Some("6_chat_attach"); }
                4 if sf == 14 => { press = Some(KeyPad::Y); } // select the photo
                4 if sf == 20 => { press = Some(KeyPad::X); stage = 5; sf = 0; log("open photo"); }
                5 if app.scr == ui::Scr::Viewer && sf > 6 => { snap = Some("7_viewer"); stage = 6; sf = 0; }
                6 if sf == 10 => { press = Some(KeyPad::B); }
                6 if sf == 20 => { snap = Some("8_chat_thumb"); press = Some(KeyPad::Y); }
                6 if sf == 26 => { press = Some(KeyPad::X); stage = 7; sf = 0; log("open voice"); } // voice note
                7 if matches!(app.be.att_status(), ui::backend::AttStatus::Audio { pos_ms, .. } if pos_ms > 2500) => { snap = Some("9_voice_playing"); press = Some(KeyPad::X); stage = 8; sf = 0; } // X again = pause
                8 if sf == 20 => { snap = Some("10_voice_paused"); }
                8 if sf == 60 => { stage = 70; sf = 0; }
                // voice note out: SELECT opens the recorder, X records the synthetic tone, A uploads to the fake CDN
                70 if sf == 5 => { press = Some(KeyPad::SELECT); }
                70 if sf == 15 => { snap = Some("voice_send_1_ready"); }
                70 if sf == 20 => { press = Some(KeyPad::X); stage = 71; sf = 0; log("voice: record"); }
                71 if matches!(app.be.voice_status(), ui::backend::VoiceState::Recording { ms, .. } if ms >= 3000) && sf % 30 == 0 && snap_once(&mut did, 1) => { snap = Some("voice_send_2_recording"); }
                71 if matches!(app.be.voice_status(), ui::backend::VoiceState::Recording { ms, .. } if ms >= 4200) => { press = Some(KeyPad::X); stage = 72; sf = 0; }
                71 if sf > 60 * 20 => { log("voice: recording timeout"); break; }
                72 if sf == 10 => { snap = Some("voice_send_3_ready"); log(&format!("voice: status {:?}, encoder cpu {} ms", app.be.voice_status(), app.be.voice.last_cpu.as_millis())); }
                72 if sf == 14 => { press = Some(KeyPad::A); stage = 73; sf = 0; log("voice: send"); }
                73 if matches!(app.be.voice_status(), ui::backend::VoiceState::Working { pct, .. } if pct >= 30) && snap_once(&mut did, 2) => { snap = Some("voice_send_4_uploading"); }
                73 if app.scr == ui::Scr::Chat && app.be.messages(1).iter().any(|m| m.from_me && m.att.is_some()) => { stage = 74; sf = 0; log("voice: sent bubble in chat"); }
                73 if sf > 60 * 60 => { log(&format!("voice: upload timeout, status {:?}", app.be.voice_status())); break; }
                74 if sf == 2 => { press = Some(KeyPad::R); }
                74 if sf == 10 => { snap = Some("voice_send_5_chat_sent"); log(&app.be.sim_voice_dump(&format!("{DIR}/ui/voice_out.mp3"))); }
                74 if sf == 14 => { press = Some(KeyPad::X); stage = 75; sf = 0; log("voice: open own note"); }
                75 if matches!(app.be.att_status(), ui::backend::AttStatus::Audio { pos_ms, .. } if pos_ms > 1500) => { snap = Some("voice_send_6_playing"); press = Some(KeyPad::X); stage = 20; sf = 0; }
                75 if sf > 60 * 40 => { log(&format!("voice: playback timeout, att {}", att_text(&app.be.att_status()))); stage = 20; sf = 0; }
                5 | 7 if sf > 60 * 60 => { log("attachment stage timeout"); break; }
                                20 if sf == 2 => { press = Some(KeyPad::R); } // back to the newest messages
                20 if sf == 5 => { app.be.sim_call(0); stage = 21; sf = 0; } // Bob rings: auto-declined
                21 if app.toast.is_some() && app.be.messages(1).len() >= 6 && sf > 10 => { snap = Some("6_call_toast"); stage = 22; sf = 0; }
                22 if sf == 5 || sf == 18 => { press = Some(KeyPad::R); if sf == 5 { app.be.sim_call(1); } }
                22 if app.be.messages(1).len() >= 7 && app.toast.is_none() && sf > 20 => { snap = Some("7_call_history"); stage = 23; sf = 0; }
                23 if sf == 5 => { tap = Some((160, 210)); } // Atras
                23 if sf == 25 => { snap = Some("8_list_call"); stage = 24; sf = 0; }
                24 if sf == 20 => { stage = 40; sf = 0; }
                // profiles + receipts: names, photos, initials fallback, ticks, the phone's contact names
                40 if sf == 5 => { app.be.sim_profiles(2); }
                40 if sf > 30 && threads.first().is_some_and(|t| t.name == "Bob Simulado" && t.avatar.is_some()) && app.be.me().is_some_and(|m| m.1.is_some()) && threads.len() >= 2 => { snap = Some("profiles_1_list"); stage = 41; sf = 0; }
                41 if sf == 5 => { tap = Some((100, 20)); }
                41 if sf == 30 => { snap = Some("profiles_2_chat_sent"); stage = 42; sf = 0; }
                42 if sf == 5 => { app.be.sim_profiles(0); } // Bob: delivered
                42 if sf > 10 && last_state(&app) == Some(2) => { stage = 43; sf = 0; }
                43 if sf == 8 => { snap = Some("profiles_3_delivered"); }
                43 if sf == 12 => { app.be.sim_profiles(1); } // Bob: read
                43 if sf > 20 && last_state(&app) == Some(3) => { stage = 44; sf = 0; }
                44 if sf == 8 => { snap = Some("profiles_4_read"); stage = 46; sf = 0; }
                46 if sf == 5 => { tap = Some((160, 210)); } // Atras
                46 if sf == 25 => { app.be.sim_profiles(3); } // the phone's contacts sync names Bob
                46 if sf > 40 && app.be.list_threads().first().is_some_and(|t| t.name == "Roberto (movil)") => { snap = Some("profiles_5_phone_name"); stage = 50; sf = 0; }
                // groups (receive-only): sender-key distribution + messages in a group thread, read-only chat
                50 if sf == 2 || sf == 6 || sf == 10 => { press = Some(KeyPad::B); } // close the keyboard / leave Bob's chat (B is a no-op in the list)
                50 if sf == 14 => { app.be.sim_group(true); } // Carla's message arrives BEFORE her key: held, then opens
                50 if sf > 40 && threads.iter().any(|t| t.group && app.be.messages(t.id).len() >= 3 && app.be.messages(t.id).iter().any(|m| m.who == "Carla Prueba")) => { snap = Some("groups_1_list"); stage = 51; sf = 0; }
                51 if sf == 5 => { let i = threads.iter().position(|t| t.group).unwrap_or(0) as i32; tap = Some((100, i * 46 + 20)); } // its row on the bottom screen
                51 if sf == 30 => { snap = Some("groups_2_chat"); tap = Some((150, 104)); } // Escribir: ignored in a group
                51 if sf == 40 => { tap = Some((60, 104)); } // Enviar: ignored too
                51 if sf == 60 => { snap = Some("groups_3_readonly"); for t in threads.iter().filter(|t| t.group) { log(&format!("groups: thread '{}' last '{}'", t.name, t.last)); for m in app.be.messages(t.id) { log(&format!("  who='{}' me={} '{}'", m.who, m.from_me, m.text)); } } }
                51 if sf == 70 => { tap = Some((160, 210)); } // Atras
                51 if sf == 90 => { stage = 90; sf = 0; }
                // key change: Bob reinstalls Signal; his message is kept, the contact is flagged, sending is blocked until approved
                90 if sf == 2 || sf == 6 => { press = Some(KeyPad::B); } // leave the group chat
                90 if sf == 10 => { app.be.sim_key_change(); }
                90 if sf > 40 && threads.iter().any(|t| t.trust == tresigma_core::store::TrustState::Changed) => { snap = Some("correctness_1_list"); stage = 91; sf = 0; }
                91 if sf == 5 => { let i = threads.iter().position(|t| t.id == 1).unwrap_or(0) as i32; tap = Some((100, i * 46 + 20)); }
                91 if sf == 30 => { snap = Some("correctness_2_chat_changed"); }
                91 if sf == 34 => { tap = Some((260, 104)); } // Seguridad
                91 if sf > 40 && app.safety_ready() => { snap = Some("correctness_3_safety"); log(&format!("safety number: {} digits", app.be.safety_number(1).map_or(0, |n| n.len()))); stage = 92; sf = 0; }
                92 if sf == 10 => { tap = Some((160, 50)); } // Aprobar clave nueva
                92 if sf == 20 => { snap = Some("correctness_4_approved"); }
                92 if sf == 24 => { tap = Some((160, 50)); } // Marcar como verificado
                92 if sf == 34 => { snap = Some("correctness_5_verified"); }
                92 if sf == 38 => { tap = Some((60, 210)); } // Atras (to the chat)
                92 if sf == 50 => { snap = Some("correctness_6_chat_verified"); }
                92 if sf == 54 => { tap = Some((60, 210)); } // Atras (to the list)
                92 if sf == 80 => { stage = 93; sf = 0; }
                // disappearing messages: Bob sets a 60 s timer (the emulator runs ~4 frames/s, so frame counts are not seconds) and writes; reading starts the countdown, then the message is gone
                93 if sf == 5 => { app.be.sim_timer(60); }
                93 if sf > 30 && app.be.messages(1).iter().any(|m| m.text.starts_with("Este mensaje")) => { let i = threads.iter().position(|t| t.id == 1).unwrap_or(0) as i32; tap = Some((100, i * 46 + 20)); stage = 94; sf = 0; }
                94 if sf == 12 => { snap = Some("correctness_7_timer_chat"); log(&format!("timer: {:?}", app.be.messages(1).last().map(|m| m.exp))); }
                94 if sf > 60 && !app.be.messages(1).iter().any(|m| m.text.starts_with("Este mensaje")) => { stage = 95; sf = 0; }
                95 if sf == 30 => { snap = Some("correctness_8_expired"); }
                95 if sf == 36 => { press = Some(KeyPad::B); stage = 200; sf = 0; }
                // blocking: Seguridad > Bloquear; Bob's next message is dropped after decrypt (not stored); unblock and it flows again
                200 if sf == 10 => { let i = threads.iter().position(|t| t.id == 1).unwrap_or(0) as i32; tap = Some((100, i * 46 + 20)); n_msgs = app.be.messages(1).len(); }
                200 if sf == 34 => { tap = Some((260, 104)); } // Seguridad
                200 if sf > 40 && app.safety_ready() => { press = Some(KeyPad::X); stage = 201; sf = 0; }
                201 if sf == 10 => { snap = Some("block_1_safety_blocked"); }
                201 if sf == 14 => { tap = Some((60, 210)); } // Atras (to the chat)
                201 if sf == 30 => { snap = Some("block_2_chat_banner"); app.be.sim_text("Mensaje de Bob mientras esta bloqueado"); }
                201 if sf == 90 => { log(&format!("blocked: msgs {} -> {} ; {}", n_msgs, app.be.messages(1).len(), app.be.sim_diag())); tap = Some((60, 210)); } // Atras (to the list)
                201 if sf == 110 => { snap = Some("block_3_list"); }
                201 if sf == 114 => { let i = threads.iter().position(|t| t.id == 1).unwrap_or(0) as i32; tap = Some((100, i * 46 + 20)); }
                201 if sf == 140 => { tap = Some((260, 104)); }
                201 if sf > 150 && app.safety_ready() => { press = Some(KeyPad::X); stage = 202; sf = 0; } // Desbloquear
                202 if sf == 10 => { snap = Some("block_4_safety_unblocked"); app.be.sim_text("Ya puedes leerme"); }
                202 if sf > 20 && app.be.messages(1).iter().any(|m| m.text == "Ya puedes leerme") => { log(&format!("unblocked: message arrived; msgs {}", app.be.messages(1).len())); press = Some(KeyPad::B); stage = 203; sf = 0; }
                203 if sf == 6 => { press = Some(KeyPad::B); }
                203 if sf == 14 => { stage = 204; sf = 0; }
                // About screen: SELECT on the list, page down twice, back
                204 if sf == 4 => { press = Some(KeyPad::SELECT); }
                204 if sf == 12 => { snap = Some("about_1"); }
                204 if sf == 16 => { press = Some(KeyPad::R); }
                204 if sf == 24 => { snap = Some("about_2"); }
                204 if sf == 28 => { press = Some(KeyPad::R); }
                204 if sf == 36 => { snap = Some("about_3"); }
                204 if sf == 40 => { press = Some(KeyPad::B); }
                204 if sf == 46 => { snap = Some("about_4_back_to_list"); stage = 60; sf = 0; }
                200..=204 if sf > 60 * 60 => { log(&format!("block stage {stage} timeout; status {}", app.be.status())); break; }
                93..=95 if sf > 60 * 90 => { log(&format!("timer stage {stage} timeout; msgs {}", app.be.messages(1).len())); break; }
                90..=92 if sf > 60 * 60 => { log(&format!("correctness stage {stage} timeout; status {}", app.be.status())); break; }
                50..=51 if sf > 60 * 60 => { log(&format!("groups stage {stage} timeout; status {}", app.be.status())); break; }
                // stickers + previews: Bob sends a sticker while we sit on the list (pre-fetched), open the chat, photo preview, cache after a "restart"
                60 if matches!(sf, 2 | 8 | 14) => { if app.scr == ui::Scr::Chat { press = Some(KeyPad::B); } } // B closes the keyboard, then leaves the chat
                60 if sf == 22 => { app.be.sim_sticker(1); log(&format!("sticker 1 sent by Bob (screen {:?})", app.scr as u8)); }
                60 if sf > 30 && app.scr == ui::Scr::List && app.be.list_threads().first().is_some_and(|t| t.last.starts_with("[Sticker]")) && app.be.messages(1).last().and_then(|m| m.att.as_ref()).is_some_and(|a| a.thumb.is_some()) => { log(&format!("sticker pre-fetched from the list screen: {}", app.be.sim_diag())); snap = Some("stickers_1_list"); stage = 61; sf = 0; }
                60 if sf > 60 * 40 => { log(&format!("sticker timeout: {}", app.be.sim_diag())); stage = 30; sf = 0; }
                61 if (1..=3).contains(&sf) => { press = Some(KeyPad::DPAD_UP); } // Bob's row is the newest, the selection may still sit on the group
                61 if sf == 5 => { press = Some(KeyPad::A); } // open the first row (a held touch would land on the draft box and raise the keyboard)
                61 if sf == 30 => { snap = Some("stickers_2_chat"); }
                61 if sf == 36 => { press = Some(KeyPad::Y); } // previous attachment: sticker -> our voice note -> Bob's voice note -> the photo
                61 if sf == 40 => { press = Some(KeyPad::Y); }
                61 if sf == 44 => { press = Some(KeyPad::Y); }
                61 if sf == 60 && app.be.messages(1).iter().any(|m| m.att.as_ref().is_some_and(|a| a.kind == tresigma_core::attach::Kind::Image && a.thumb.is_some())) => { log(&format!("photo preview present: {}", app.be.sim_diag())); snap = Some("previews_1_chat_photo"); stage = 62; sf = 0; }
                61 if sf > 60 * 40 => { log(&format!("photo preview timeout: {}", app.be.sim_diag())); stage = 30; sf = 0; }
                62 if sf == 5 => { press = Some(KeyPad::X); } // the viewer still shows the full-size photo
                62 if app.scr == ui::Scr::Viewer && sf > 10 => { snap = Some("previews_2_viewer"); stage = 63; sf = 0; }
                63 if sf == 10 => { press = Some(KeyPad::B); }
                63 if sf == 20 => { tap = Some((160, 210)); } // Atras to the list
                63 if (30..=33).contains(&sf) => { press = Some(KeyPad::DPAD_UP); }
                63 if sf == 40 => { app.be.sim_drop_thumbs(); log(&format!("thumbs dropped; CDN gets sticker={} photo={}", app.be.sim_cdn_gets("sim-sticker"), app.be.sim_cdn_gets("sim-attachment-0"))); press = Some(KeyPad::A); }
                63 if sf == 80 => { log(&format!("after reopen: CDN gets sticker={} photo={}; {}", app.be.sim_cdn_gets("sim-sticker"), app.be.sim_cdn_gets("sim-attachment-0"), app.be.sim_diag())); snap = Some("previews_3_from_cache"); stage = 30; sf = 0; }
                40..=46 if sf > 60 * 90 => { log(&format!("profiles stage {stage} timeout; status {}; threads {:?}; me {:?}; {}", app.be.status(), threads.iter().map(|t| (t.name.clone(), t.avatar.is_some())).collect::<Vec<_>>(), app.be.me().map(|m| m.1.is_some()), app.be.sim_diag())); break; }
                _ => {}
            }
            if let Some(k) = press { inp.down |= k; }
            let st = format!("{}", att_text(&app.be.att_status()));
            if st != last_att { log(&format!("frame {frames}: att {st}")); last_att = st; }
            if let Some(t) = tap { touch = t; hold = 3; inp.tdown = true; }
            if hold > 0 { hold -= 1; inp.touch = Some(touch); inp.held |= KeyPad::TOUCH; }
            if frames > 60 * 600 { log(&format!("timeout in stage {stage}; status {}", app.be.status())); break; }
            if !ui::apt_alive() || !app.update(&inp) { break; }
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
        app.be.shutdown();
        let msgs = app.be.messages(1);
        log(&format!("DONE stage {stage} frames {frames} msgs {} heap peak {peak}K linear free min {min_free}K", msgs.len()));
        for m in &msgs { log(&format!("  {} {}", if m.from_me { "me " } else { "bob" }, m.text)); }
    }
}
