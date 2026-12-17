# Phase 6: feasibility of 1:1 Signal voice calls on a Nintendo 3DS

Study only. No call feature was written. Code: `tresigma-calls/` (benchmark app). Raw output: `docs/screens/calls/bench_top.png`, `bench_bot.png`.
Sources studied: signalapp/ringrtc @ `ad6559b` (v2.78.2, webrtc 8127b), libsignal-service-rs `src/websocket/calling.rs`, `protobuf/SignalService.proto`, libopus @ `4e56a2e`.

## Verdict

**GO-with-limits, gated on a hardware run.**
- **Old 3DS/2DS (268 MHz, 1 core):** only with a degraded TX profile (Opus complexity 0-1, 16 kHz mono SILK, 20 ms, relay-only ICE). Measured 27% of the core at the ideal 1-CPI bound (incl. a 40 ms/s allowance for I/O), estimated 30-54% on real silicon (UNMEASURED). Anything at complexity >= 5 is marginal or over budget; Signal's own 48 kHz/32 kbps/c9/60 ms profile is 62% ideal and 68-124% estimated: NO-GO as a sustained load.
- **New 3DS (804 MHz + L2):** comfortable, ~14-26% estimated for c0..c5 (UNMEASURED).
- Do not start building until `tresigma-calls` has been run on real hardware (Azahar cannot show real-ARM11 CPI).
- Fallback that is always safe: show "incoming call" from the Offer, reply Hangup(DECLINED)/Busy, record call history from sync messages. No audio.

Blocking items, in order:
1. **CPU (Old 3DS).** Opus *encode* dominates: 3.3 ms (c0/c1) .. 15.5 ms (c9) per 20 ms frame at 16 kHz (inline-asm build). See table. Crypto is not a problem.
2. **From-scratch network stack.** RingRTC cannot be ported (below). ICE+STUN+TURN+SRTP/SRTCP+RTP data messages must be rewritten; the media SDP parameters (payload types, header extensions) live in Signal's WebRTC C++ fork, not in the RingRTC repo, so they must be reverse-engineered from a capture. Largest unknown, hardware-independent.
3. **WiFi/jitter.** 802.11b/g only; not measured on real hardware. Needs 60-120 ms jitter buffer on top of the codec latency.
4. **Threads.** Old 3DS: one app core; a second core only as the OS-limited "syscore" share (`APT_SetAppCpuTimeLimit` exists in libctru; the exact percentages are from memory, verify). New 3DS: second core + `osSetSpeedupEnable` (804 MHz).
5. **Mic/audio.** libctru `mic.h` offers 32728/16364/10909/8182 Hz, not 16000: a 16364->16000 resampler is needed (small). Playback via ndsp (needs DSP firmware).
RAM is not blocking: Opus enc 29 KB + dec 18 KB state, measured +47 KB heap per codec pair; plus <=16-32 KB jitter buffer.

## 1. Signal 1:1 voice call protocol (what a client must speak)

### 1.1 Signaling over the message channel
Calls ride the normal pairwise-encrypted message path (Phase 2 stack): `Content.callMessage = 3` (SignalService.proto:110), type `CallMessage` (proto:123). Opaque blobs are interpreted only by RingRTC:
| Message | Fields | Notes |
|---|---|---|
| `Offer` | `id` u64 (call id), `type` OFFER_AUDIO_CALL/VIDEO, `opaque` | opaque = `signaling.Offer{v4}` |
| `Answer` | `id`, `opaque` | opaque = `signaling.Answer{v4}` |
| `IceUpdate` (repeated) | `id`, `opaque` | opaque = `signaling.IceCandidate{added_V3{sdp} \| removed SocketAddr}`; sent continually during the call |
| `Busy` | `id` | |
| `Hangup` | `id`, `type` NORMAL/ACCEPTED/DECLINED/BUSY/NEED_PERMISSION, `deviceId` | multi-device: ACCEPTED/DECLINED/BUSY "on another device" |
| `Opaque` | `data`, `urgency` | group calls/ringing only (out of scope) |
`ConnectionParametersV4` (ringrtc `protobuf/protobuf/signaling.proto`): `public_key` (32 B X25519), `ice_ufrag`, `ice_pwd`, `max_bitrate_bps`, video codec lists (ignore for audio). Versions: V1 (SDP+DTLS+SCTP), V2, V3 (custom DH replaces DTLS) are legacy; only V4 offers/answers are accepted (`rust/src/core/signaling.rs:23-30`). Rust types: `Offer/Answer/Ice/Hangup/Busy` at `signaling.rs:46-50,99,160,213,344`.

### 1.2 ICE / relays
- TURN credentials: authenticated WebSocket request `GET /v2/calling/relays` -> `{relays:[{username,password,ttl,urls,urlsWithIps,hostname}]}`, URLs are RFC 7065 (`turn:host:3478?transport=udp`, also tcp/tls variants). Source: libsignal-service-rs `src/websocket/calling.rs:40` (the `/v2/calls/relays` spelling in the task does not exist). TLS TURN needs `hostname` for cert checks.
- Relay-only mode: `IceConfig.hide_ip` -> `PeerConnectionKind::Relayed` (`rust/src/core/endpoint.rs:44-58`). Relayed routes cap send rate at 1 Mbps (`connection.rs:261`), irrelevant for audio.
- Full ICE by WebRTC's agent: shared ICE gatherer, ufrag/pwd from V4, candidates exchanged as SDP candidate lines (`signaling.rs:295`, `connection.rs:641-720`). The peer is a full agent (cannot signal ICE-lite: no field for it), so the 3DS must run checks itself: STUN Binding with `USERNAME=remote:local`, MESSAGE-INTEGRITY (HMAC-SHA1, remote pwd), FINGERPRINT, PRIORITY, ICE-CONTROLLING/CONTROLLED + tie-breaker, USE-CANDIDATE; answer peer checks; periodic consent/keepalive.

### 1.3 Media security: not DTLS-SRTP
RingRTC replaced DTLS with a signaled DH exchange (`connection.rs:2394-2455`, `negotiate_srtp_keys`): X25519(local secret, remote `public_key`) -> HKDF-SHA256 (salt = 32 zero bytes, info = `"Signal_Calling_20200807_SignallingDH_SRTPKey_KDF" || caller_identity_key || callee_identity_key`) -> 2 x (32-byte key + 12-byte salt) for the suite **AEAD_AES_256_GCM** (`SrtpCryptoSuite::AeadAes256Gcm = 8`, `sdp_observer.rs:31-36`). Offer-side key encrypts caller->callee. DTLS is disabled in the SDP via `disable_dtls_and_set_srtp_key` (`connection.rs:781,895`). So a peer will only talk AES-256-GCM SRTP: AES-128-CM+HMAC-SHA1 (RFC 3711) is not an option. Per-packet nonce/AAD follow RFC 7714 (RTP header = AAD, 16-byte tag, IV = salt XOR SSRC/ROC/SEQ); session-key derivation inside SRTP is libsrtp's job on the C++ side, not visible in this repo (verify against a capture). Authenticity comes from the identity keys in the KDF plus the authenticated message channel.

### 1.4 Audio codec
`webrtc/media.rs:445-470` (`AudioEncoderConfig::default`): Opus, ptime **60 ms**, **32 kbps CBR**, complexity **9**, DTX on, in-band FEC on, bandwidth Auto, optional adaptation and DRED (needs downloaded DNN assets; off by default). Opus RTP clock is 48 kHz. Decoder complexity default 0 (`media.rs:520-530`). Jitter buffer default `max_packets 50`, `max_target_delay 500 ms` (`peer_connection_factory.rs:364-376`). Receiver can ask the sender for a lower bitrate (`ConnectionParametersV4.max_bitrate_bps`, `ReceiverStatus.max_bitrate_bps`). Any valid Opus packet (2.5-120 ms) is decodable by the peer, so the 3DS may send 16 kHz/20 ms/low complexity; the receive side must handle 60 ms 32 kbps packets (SILK/hybrid up to 48 kHz; decoding to 16 kHz output is allowed).

### 1.5 "Data channel"
No SCTP/DTLS data channel (that was V1). Control messages are protobuf `rtp_data.Message` (`accepted`, `hangup`, `senderStatus`, `receiverStatus`, `seqnum`) inside SRTP packets with **payload type 101, SSRC 0xD** (`connection.rs:89-90`), resent every 1000 ms (`connection.rs:70`). `Accepted` is what moves a ringing call to connected, so it is mandatory.

### 1.6 Out of scope
Group calls, call links, SFU (`core/group_call.rs`, `lite/sfu.rs`), video, screen share, DRED.

### 1.7 Minimal subset for 1:1 audio
1. CallMessage Offer/Answer/IceUpdate/Hangup/Busy in the existing message stack (protobuf only).
2. `GET /v2/calling/relays` over the existing authenticated WebSocket.
3. X25519 + HKDF-SHA256 (RustCrypto/libsignal already vendored).
4. UDP: STUN client with MESSAGE-INTEGRITY/FINGERPRINT (HMAC-SHA1), TURN client (Allocate, CreatePermission, ChannelBind, Refresh; long-term credentials). Recommended minimal path: **relay-only** (single TURN candidate), no host/srflx gathering.
5. RTP/SRTP with AEAD_AES_256_GCM (+SRTCP, minimal RTCP RR/SR), RTP-data message 101/0xD.
6. Opus (libopus fixed-point), jitter buffer, mic 16364 Hz -> 16 kHz resampler, ndsp output.

### 1.8 Why RingRTC itself cannot be used
RingRTC's Rust layer (`rust/src/core`, ~25 kLOC, incl. group calls; deps tokio/prost/x25519-dalek) is a state machine around Signal's **prebuilt C++ libwebrtc** (`webrtc-sys`, `prebuilt_webrtc` feature; built with depot_tools/gn per BUILDING.md for Android, iOS, desktop). WebRTC provides ICE, TURN, SRTP (libsrtp), RTP/RTCP, NetEq jitter buffer, audio device module, congestion control. That is a Chromium-scale C++17 codebase with BoringSSL, abseil and threading assumptions and no armv6k/Horizon target (Chromium/WebRTC arm builds assume ARMv7). Practically impossible to build or run in 64 MB on a 268 MHz ARM11. The Rust state machine could in principle be reused with a custom `PeerConnection` behind the `sim` ffi seam (`webrtc/sim/`), but that is a large unproven integration and still needs our own ICE/SRTP/RTP; a from-scratch ~3-5 kLOC stack (item list in 1.7) is the realistic route. Not attempted.

## 2. Benchmarks (`tresigma-calls`, Azahar 2127.1.1)

### 2.1 What the numbers mean (read this first)
The guest code is JIT-translated and executed by the **host CPU** inside Azahar, but the timer the app reads (`svcGetSystemTick`, 268.11 MHz) is Azahar's **emulated guest clock**, not host time. Calibration inside the app:
- ALU loop, 40 M instructions: 40,152,618 ticks = **1.004 tick/instr**.
- 1 M guaranteed cache-line misses over a 32 MB buffer: **1.000 tick/instr** (no cache/memory-latency model).
- Host wall time (mtime of marker files) tracks the emulated time, e.g. crypto phase emulated 1.56 s vs wall 1.60 s, so the emulator is paced at real time and host speed is not visible at all.
(libopus note: the first runs used the generic-C fixed-point build; the numbers below use `OPUS_ARM_INLINE_ASM/EDSP/MEDIA`, i.e. ARMv5E/v6 multiply intrinsics, which cut instruction count ~35%. The generic-C numbers are kept in the table for comparison.)
Therefore every time below = (instruction count) / 268 MHz, i.e. a best-case **CPI = 1.0 lower bound** for an ARM11 at 268 MHz. It is *not* host speed and *not* a hardware measurement. (Side effect: older notes in PLAN.md "host times, ARM11 will be 20-50x slower" almost surely overstate; e.g. libsignal PQXDH 69 ms is guest-cycle time, i.e. ~18 M cycles. Re-derive if it matters.)

Real-ARM11 factor (**UNMEASURED**): ARM1176 reaches ~1.25 DMIPS/MHz in Dhrystone (en.wikipedia.org/wiki/List_of_ARM_processors: 965 DMIPS @ 772 MHz), i.e. roughly CPI ~1.0-1.2 on L1-resident integer code. Opus working set (29 KB enc + 18 KB dec state + tables) exceeds the 16 KB L1D, Old 3DS has no L2, and fixed-point code is multiply-latency heavy, so I use x1.1 (optimistic), x1.5 (expected), x2.0 (pessimistic). New 3DS: x3 clock (804 MHz) + 2 MB L2, applied as /3 on top (also UNMEASURED; Azahar cannot show it). Azahar PR #2262 ("model ARM11 MPCore timing per TRM") may change this clock in later versions; the measured 2127.1.1 behaves as 1 tick/instruction.

### 2.2 Measured: libopus (git 4e56a2e) fixed-point, `-march=armv6k`, inline-asm multiply macros, mono, VOIP, `OPUS_SIGNAL_VOICE`, CBR, FEC on, DTX off, synthetic speech-like signal (real speech may differ by +-20%)
ms per frame, ideal CPI=1. Mode = frames chosen by Opus out of 100 (S = SILK, H = hybrid, C = CELT; from the TOC byte). 16 kHz runs are all SILK, 48 kHz/32 kbps runs are all hybrid, i.e. the modes real Signal traffic uses.
| enc rate>dec rate | kbps | cplx | ptime | mode | encode | decode | decode w/ 20% PLC | enc+dec % of real time | encode, generic C build |
|---|---|---|---|---|---|---|---|---|---|
| 16>16k | 16 | 9 | 20 | S100 | 14.28 | 0.32 | 0.38 | 73% | 22.60 |
| 16>16k | 24 | 9 | 20 | S100 | 15.53 | 0.34 | 0.40 | 79% | 24.61 |
| 16>16k | 24 | 5 | 20 | S100 | 8.34 | 0.33 | 0.39 | 43% | 11.89 |
| 16>16k | 24 | 2 | 20 | S100 | 6.77 | 0.32 | 0.39 | 35% | 9.90 |
| 16>16k | 16 | 1 | 20 | S100 | 3.34 | 0.30 | 0.37 | 18% | 4.50 |
| 16>16k | 16 | 0 | 20 | S100 | 3.31 | 0.30 | 0.37 | 18% | 4.51 |
| 48>48k | 32 | 9 | 20 | H100 | 10.63 | 1.37 | 1.40 | 60% | 15.59 |
| 48>48k | 32 | 9 | 60 | H100 | 31.16 | 4.13 | 4.21 | 59% | 45.37 |
| 48>16k | 32 | 9 | 20 | H100 | 10.63 | 1.20 | 1.23 | 59% | 15.59 |
| 48>16k | 32 | 9 | 60 | H100 | 31.16 | 3.62 | 3.69 | 58% | 45.37 |
| 48>48k | 24 | 5 | 20 | H100 | 7.04 | 1.33 | 1.37 | 42% | 9.67 |
Rows "48>16k" mean a Signal-default stream (48 kHz encoder) decoded at 16 kHz output; for those only the decode column is the 3DS-relevant number (that is the RX cost of a real call peer: 3.62 ms per 60 ms packet = 60 ms/s). Opus encode at c>=7 includes the tonality analysis. Codec state: encoder 29,244 B, decoder 18,344 B.

### 2.3 Measured: per-packet crypto (mbedtls 2.28 from portlibs; RustCrypto `aes`+`ctr`+`hmac`+`sha1`), us per packet, 12-byte RTP header, ideal CPI
| payload | AES-256-GCM (what Signal uses) | AES-128-GCM | AES-128-CM+HMAC-SHA1 (mbedtls) | same, RustCrypto soft |
|---|---|---|---|---|
| 60 B | 53 | 46 | 45 | 81 |
| 240 B | 158 | 139 | 105 | 149 |
No hardware AES is used (the ARM11 has none; the 3DS AES engine behind the `ps` service does CBC/CTR/CCM only and costs IPC per call, not GCM). 100 packets/s (20 ms ptime both ways) = 5.3 ms/s = 0.5% of the core.

### 2.4 Measured: UDP / STUN
One STUN Binding request (RFC 5389) to `stun.l.google.com:19302` from the `.3dsx` via libctru sockets (std `UdpSocket`): DNS ok, reply received (32 B, valid transaction id, mapped-address attribute present). RTT 17 ms on the emulated clock (blocked time is not faithfully emulated), <=67 ms host wall (includes creating a marker file). Proves UDP + DNS + the socket API work from a 3DS app; says nothing about 3DS WiFi latency/jitter since Azahar uses the host network.
**Disclosure: the study budget was one STUN request, but I launched the app four times before adding a skip switch, so four Binding requests (plus four DNS lookups) went out to the public Google STUN server; the STUN step is now skipped via a flag file, the last (inline-asm) run sent none. No Signal traffic was generated.** The STUN result above is from the first run.

### 2.5 Per-second CPU budget (single core, 16 kHz mono, GCM-256 both ways, RX = worst measured decode of Signal's 48 kHz/32 kbps/60 ms stream at 16 kHz output = 60 ms/s)
Crypto 6 ms/s (100 packets/s). Misc (net IPC, mic, resample, ndsp, STUN/consent keepalive) is an UNMEASURED allowance of 40 ms/s.
| TX profile | encode ms/s | total @1.0 | x1.1 | x1.5 | x2.0 | New 3DS (/3, x1.5) |
|---|---|---|---|---|---|---|
| 16 kHz c9, 24 kbps, 20 ms | 777 | 88% | 97% | 132% | 177% | 44% |
| 16 kHz c5, 24 kbps, 20 ms | 417 | 52% | 58% | 78% | 105% | 26% |
| 16 kHz c2, 24 kbps, 20 ms | 339 | 45% | 49% | 67% | 89% | 22% |
| **16 kHz c0/c1, 16 kbps, 20 ms** | **166** | **27%** | **30%** | **41%** | **54%** | **14%** |
| Signal default 48 kHz c9 32 kbps 60 ms (reference; mic gives only 16 kHz) | 519 | 62% | 68% | 93% | 124% | 31% |
Rule of thumb: stay under ~60% sustained (UI, WiFi bursts, audio-callback safety). On Old 3DS only the c0/c1 row passes at every factor; c2/c5 pass only if the factor is <=1.3. Packet count does not change encode cost per second.

## 3. Hardware-only unknowns (cannot be answered in Azahar)
- Real ARM11 CPI on the Opus encoder (cache behaviour); the x1.1/1.5/2.0 factor.
- New 3DS 804 MHz/L2 speedup, 2nd-core scheduling, syscore time-share on Old 3DS.
- 3DS WiFi RTT/jitter/loss at 20 ms packet rate, power-save behaviour, socket-service (soc) IPC cost per sendto/recvfrom at 100 pkt/s.
- Mic service quality/latency (16364 Hz), ndsp underrun behaviour, DSP firmware availability.
- Behaviour of the real RingRTC peer against a from-scratch client (media SDP parameters, RTCP, transport-cc, consent checks): needs a capture against a real call; no Signal traffic was generated in this study.

## 4. Reproduce
`cd tresigma-calls && OPUS_DIR=<xiph/opus checkout> cargo +nightly 3ds build --release`; run the `.3dsx` in Azahar; results in `sdmc:/3ds/tresigma/calls/bench.txt`, framebuffers `top.raw`/`bot.raw` (libctru console = RGB565 column-major, not BGR8), marker files `mark_*` for host wall time.

## Sources
- RingRTC: https://github.com/signalapp/ringrtc (files cited above)
- libsignal-service-rs `calling.rs`, `SignalService.proto`
- libopus: https://github.com/xiph/opus
- ARM1176 DMIPS: https://en.wikipedia.org/wiki/List_of_ARM_processors ; ARM11 90 nm 750 MHz/>920 DMIPS release: https://www.eetimes.com/arm11-cpu-and-physical-ip-combo-delivers-750-mhz-at-90-nm/
- Azahar timing PRs: https://github.com/azahar-emu/azahar/pull/2262 , https://github.com/azahar-emu/azahar/pull/1093
- RFC 7714 (AEAD SRTP), RFC 8445 (ICE), RFC 5766 (TURN), RFC 7065 (TURN URIs) (standards, not fetched)
- libctru headers in /opt/devkitpro/libctru/include (mic.h, apt.h, ps.h, os.h)
