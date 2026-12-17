# Audio decoder evaluation: symphonia (pure Rust) vs faad2 / minimp3 (C)

Scratch crates (not committed): `/tmp/claude-1000/scratch/symph` (host + fuzz), `/tmp/claude-1000/scratch/sym3ds` (3dsx run in Azahar).
symphonia 0.6.1, features `aac,mp3,isomp4` only (`default-features=false`), `opt-level=s`, LTO. Output = first channel, i16.

## Recommendation: swap, with caveats
- AAC-LC (ADTS + M4A): swap. Faster than faad2 (31/30 vs 33 ms/s), closer to ffmpeg, no C.
- MP3: swap only if +25% cost is acceptable (49.9 vs 40.4 ms/s, 5% of one core on old 3DS at 44.1 kHz). Safe either way.
- Caveats: (1) keep our own demux/caps (see Failures); (2) wrap decode in a hard output cap (done in the test harness: 120 s mono);
  (3) release must have overflow-checks off (default) or the one overflow panic below becomes reachable.

## Numbers (10 s clips, 44.1 kHz mono)
| | symphonia 3DS (Azahar guest ticks) | faad2 / minimp3 3DS (existing log) | symphonia host |
|---|---|---|---|
| AAC ADTS | 31.07 ms/s (best-of-3 302.7 ms) | 33.24 | 3.9 ms total |
| AAC M4A | 30.22 ms/s | 33.18 | 3.9 ms |
| MP3 | 49.87 ms/s (best-of-3 484.5 ms) | 40.41 | 5.6 ms |

Accuracy vs `ffmpeg -f s16le -ac 1` (best-aligned, 400k samples):
| clip | symphonia max diff / SNR | reference C decoder max diff / SNR |
|---|---|---|
| android.aac | 1 LSB / 73.8 dB | faad2 (float): 92 / 60.8 dB |
| ios.m4a | 1 LSB / 73.8 dB (aligned at 1024-sample priming offset) | same code path as faad2 above |
| desktop.mp3 | 1 LSB / 73.8 dB | minimp3: 1 LSB / 97.7 dB |
Symphonia does not trim encoder delay (442368 samples vs 441000 for m4a/aac) and the 1 LSB error is rounding, inaudible.

Heap (counting allocator, host, decode only, excl. our input copy ~35 KB): ~0.5 MiB peak (largest single alloc 64 KiB); no per-decode leak over 300 iterations (first MP3 use allocates ~330 KiB of lazy static tables once). Includes `Cursor<Vec>` input copy; on 3DS a stored 10 s PCM Vec adds 0.88 MiB.
Binary: 3dsx 950 KiB / elf text 911 KB for a harness with the 3 clips (110 KB) embedded; tresigma-audio (faad2+minimp3+opus) text 1063 KB. Not an isolated symphonia delta.
Deps: symphonia-{core,common,metadata,codec-aac,bundle-mp3,format-isomp4}, bitflags, bytemuck, lazy_static, log, num-complex, num-traits, regex-lite, smallvec. No threads needed; builds with `cargo +nightly 3ds build` unchanged. Only 3 `unsafe` in core/codec/format crates.

## Malformed input
Host (fuzz profile, overflow-checks on, catch_unwind): 91,056 cases (empty, truncations, 1-bit flips anywhere and in the first 4 KiB, multi-byte garbage, every value of the first 48 bytes, u32 at every offset of head/tail set to 0xFFFFFFFF/0x7FFFFFFF/0x01000000/0, wrong hint, random/zero/0xFF 200 KB-1 MiB): 68,876 ok, 22,179 Err, 1 panic, 0 slow (worst 0.11 s), worst peak heap 4.7 MiB (one 4 MiB alloc, bounded).
- The panic: `ios.m4a` with u32 at offset 555 (stts entry count) = 0xFFFFFFFF -> `attempt to add with overflow` in symphonia-format-isomp4 `atoms/stts.rs:41`. Only with overflow-checks; release wraps (timestamp garbage, no memory error). Worth an upstream report.
3dsx inside Azahar (release, std unwinding): 2,361 cases (same classes, subsampled): 1,831 ok, 530 Err, 0 panics/aborts/OOM, worst peak 4.3 MiB, worst single case 485 ms.
Caveat: "ok" on corrupted input means partial garbage audio decoded, which is fine for voice notes; Err/ok both are safe. A pure-silence 1 MiB input costs ~0.1 s of probing on host (no cap on probe scan); on 3DS expect ~10x.

## Licence
Symphonia is MPL-2.0 (file-level copyleft). MPL-2.0 s3.3 explicitly permits combining into a Larger Work under GPL-2.0+/LGPL/AGPL unless a file is marked "Incompatible With Secondary Licenses"; the crates carry the plain MPL text, no such marking. So linking into a GPLv3 / AGPL-3.0-or-later app is fine; the symphonia files stay MPL (keep notices, offer their source). Other deps are MIT/Apache(/Zlib). This is better than faad2 (GPL-2.0, "or later"? the vendored tree is plain GPL-2) which is awkward against GPLv3-only.

## Alternatives checked (web)
- minimp3 / mp3-decoder crates: C wrappers (docs say unsound; not acceptable). puremp3: pure Rust, unmaintained, MP3 only, std Read.
- nanomp3: no_std, but a c2rust translation of minimp3 (memory-safety not equivalent to idiomatic safe Rust); not tested.
- rusty_aac, syom, oxideav-aac: newer pure-Rust AAC crates, maturity unverified; not tested. fdk-aac is C.

## Outcome (branch feat/symphonia)
Adopted: `tresigma-dec` crate (symphonia `=0.6.1`, aac+mp3+isomp4, overflow-checks off in release) is used by the app (`tresigma/src/audio.rs`) and the `tresigma-audio` demo; faad2, minimp3, `m4a.rs`, the C glue and the faad2 host bench were deleted. Opus (libopus, demo only) is unchanged.
