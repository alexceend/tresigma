# Sending voice notes from the 3DS

Status: research + implementation notes. Nothing here has been run against the real Signal server or CDN
(the HARD RULE of this repo: only the simulated server in `tresigma-core/src/sim*.rs`).

## 1. Which format do Signal clients play?

Evidence read from the public sources on 2026-12-17 (GitHub `main` of each client):

| Client | Records | Accepts for playback | Source |
|---|---|---|---|
| Android | AAC-LC in ADTS, 44.1 kHz mono, 32 kbit/s, contentType `audio/aac`, flag VOICE_MESSAGE | everything ExoPlayer decodes (any `audio/*`) | `app/.../audio/MediaRecorderWrapper.java` (`OutputFormat.AAC_ADTS`, `BIT_RATE = 32000`), `AudioRecorder.java` (`MediaUtil.AUDIO_AAC`) |
| iOS | AAC in `.m4a` (`kAudioFormatMPEG4AAC`) | allow-list `supportedAudioMimeTypes`: `audio/aac`, `audio/mp4`, `audio/x-m4a`, `audio/mpeg`, `audio/mp3`, `audio/wav`, `audio/aiff`, `audio/3gpp`... **no `audio/ogg`, no `audio/opus`** | `SignalServiceKit/Util/MimeTypeUtil.swift` |
| Desktop | **MP3** (LAME, 90 kbit/s VBR) with contentType `audio/mpeg` (`AUDIO_MPEG`) | Chromium `<audio>` (AAC, MP3, Ogg/Opus) | `ts/services/audioRecorder.dom.ts`, `ts/workers/mp3Encoder.std.ts`, `ts/types/MIME.std.ts` |

Consequences:

* (a) **Ogg/Opus**: rejected. We have a libopus encoder, but iOS has no Ogg or Opus entry in its MIME allow-list,
  so an iPhone would show a plain file instead of a voice-note bubble. The 3DS app cannot even replay it
  (`attach::sniff` knows ADTS/M4A/MP3 only). Not verified: whether Android's ExoPlayer plays it (it normally does).
* (b) **AAC-LC ADTS (`audio/aac`)**: guaranteed on all three (Android sends it, iOS has a special case "for legacy
  reasons" to play it, Desktop receives it from Android). But the stack has **no AAC encoder**: Fraunhofer FDK-AAC
  is GPL-incompatible (its licence forbids it), faac/ffmpeg's `aac` are LGPL with patent-notice problems and are
  big; a hand-written encoder would need the Huffman codebooks (copyable from symphonia, MPL-2.0) and a lot of
  rate-control tuning. Kept as the fallback if MP3 misbehaves.
* (c) **MP3 (MPEG-2 Layer III, 16 kHz mono)**: Desktop sends MP3 with `audio/mpeg`, so Android and iOS must already play
  it (iOS lists `audio/mpeg` and `audio/mp3`; ExoPlayer decodes MP3), and the 3DS player already decodes it
  (symphonia). 16 kHz is the MPEG-2 LSF sampling rate; MP3 at 16 kHz is plain standard-conforming, every decoder handles it.
* AMR: iOS lists only `audio/3gpp*`; no usable encoder in the stack. Rejected.

**Chosen: MP3, MPEG-2 Layer III, 16 kHz, mono, CBR 32 kbit/s, `audio/mpeg`, flags = VOICE_MESSAGE.**
Encoder: *shine* (toots/shine, fixed-point, designed for FPU-less ARM), vendored as C in `tresigma-mp3/third_party/shine`.
Licence: shine is "GNU Library General Public License, version 2 or (at your option) any later version"
(README.md of the project; COPYING = LGPL-2.0). "or later" lets us take it under LGPL-2.1/GPL-3.0, so linking it
statically into an AGPL-3.0-or-later program is allowed (no "GPLv2-only" trap). Notice added to THIRD_PARTY_NOTICES.md.
(The licence header is only in the README, not in each source file: noted as not fully verified.)

Confidence that the recipients render it as a playable voice note: about 80 % overall.
Android about 90 % (ExoPlayer + audio/* + flag), Desktop about 90 % (it is Desktop's own format), iOS about 75 %
(MIME is on the allow-list; I could not verify that iOS renders a received `audio/mpeg` flagged VOICE_MESSAGE
as the voice-note bubble rather than a file; Desktop's own MP3 voice notes should hit the same path).
The AAC-ADTS route would be about 90 % on iOS because Android's recordings take that path. Mitigation: the
encoder module is isolated, switching the codec means changing `tresigma-mp3` only.

Waveform: Signal-Android defines `audioWaveform` (max 100 bars) and `audioDurationSeconds`; the 3DS sends both,
computed from the PCM it recorded.

## 2. Attachment upload protocol (v4)

Read from Signal-Android `lib/network/.../CdnApi.kt`, `AttachmentApi.kt`, libsignal `rust/net/chat/src/ws/messages.rs`
(vendored) and libsignal-service-rs `src/push_service/cdn.rs`:

1. `GET /v4/attachments/form/upload?uploadLength=<encrypted blob length>` over the authenticated websocket
   (vendored libsignal `ws/messages.rs get_upload_form`). 200 body: `{"cdn":3,"key":"...","headers":{...},"signedUploadLocation":"https://..."}`.
   413 = too large. (Newer clients may use gRPC for this call; the REST path is still what libsignal falls back to.)
2. Create: `POST <signedUploadLocation>` with `Content-Length: 0` and the form headers except `Host`.
   cdn2 adds `Content-Type: application/octet-stream`; cdn3 adds `Upload-Defer-Length: 1`, `Tus-Resumable: 1.0.0`.
   2xx; the `Location` response header is the resumable upload URL.
3. Upload:
   * cdn3 (TUS): `PATCH <Location>` with the form headers except `Host`, `Tus-Resumable: 1.0.0`, `Upload-Offset: 0`,
     `Upload-Length: N`, `Content-Type: application/offset+octet-stream`, body = the blob. 2xx; `Upload-Offset` in
     the response should equal N.
   * cdn2: `PUT <Location>` with `Content-Range: bytes 0-(N-1)/N`, body = the blob. 2xx = complete (308 = incomplete).
4. Pointer: `cdnKey = form.key`, `cdnNumber = form.cdn`, `contentType`, `key` (64 bytes), `size` (unpadded plaintext),
   `digest` (SHA-256 of IV||ciphertext||MAC), `flags = 1`, `uploadTimestamp` (field 13), `clientUuid` (20), `audioDurationSeconds`, `audioWaveform`.
5. Blob: plaintext zero-padded to `max(541, floor(1.05^ceil(log(n)/log(1.05))))` (`PaddingInputStream.getPaddedSize`),
   then AES-256-CBC/PKCS7 + HMAC-SHA256 (existing `tresigma-media::cipher`).
6. Send the pointer in a `DataMessage.attachments` to the peer, and a `SyncMessage.Sent` copy to our other devices.

Deliberately skipped (`shortcut:` comments in code): HEAD/Range resume (we always start at offset 0 and fail the
whole send on any error), TUS creation-with-upload, incremental MAC, thumbnails/captions.

Trust boundary: we connect only to `attach::host(form.cdn)` (cdn.signal.org / cdn2 / cdn3, pinned Signal CA) and take
only path+query from `signedUploadLocation` and `Location`; a different host is refused (Android does the same host
substitution). If production hands out non-`cdnN.signal.org` hosts the upload will be refused: first thing to check if
the real test fails. Header names/values with CR/LF are rejected.

## 3. Not verified

* Everything against the real server/CDN: form path with `uploadLength`, header set, `Location` format, whether the
  production upload URL host is `cdnN.signal.org`, whether the pinned CA covers the upload hosts.
* How the iOS/Android/Desktop apps render the received MP3 as a voice note.
* Encoder CPU cost on a real Old 3DS (measured in Azahar only; see section 5).

## 4. Implementation and results

* `tresigma-mp3`: shine wrapper (16 kHz mono, 32 kbit/s CBR MPEG-2 Layer III, quality 0). Host tests: frame headers, chunking
  invariance, `ffprobe` (codec mp3, 16000 Hz, mono, duration) and `ffmpeg` decode with a 440 Hz magnitude check.
  `tresigma-dec/tests/own_voice_note.rs`: our own player decodes it.
* `tresigma-core/src/upload.rs`: form parsing/validation, cdn2/cdn3 requests, response head reader, padding buckets, pointer
  builder, `UploadJob` (16 KB per tick over the new `Net::dl_write`). `send.rs`: attachment DataMessage + sync transcript.
  `engine.rs`: `rest()`, `enqueue_att()`. Sim CDN fake (POST/PATCH/PUT) and tests for cdn2 and cdn3 (Bob decrypts the blob back).
* App: `tresigma/src/voice.rs` (mic ring -> resample 16360->16000 -> encode per frame; pad, encrypt, upload, queue),
  `tresigma/src/ui/voice.rs` (screen). Chat: SELECT or the "Voz" button opens it; X record/stop, A send, B cancel; max 60 s.
  The mic only runs on that screen; lock/sleep drops it; opening attachments is refused while uploading (shared CDN socket).
* Sim run (Azahar, synthetic tone, `--features sim-primary`): screenshots `docs/screens/voice_send_*.png`; the decrypted file Bob
  received (`ffprobe`): mp3, 16000 Hz, mono, 4.7 s; pointer: audio/mpeg, flags 1, cdn 3, digest verified, waveform 46 bars.
  Encoder cost in the emulator clock: 184 ms CPU for 4.64 s of audio (about 40 ms per second, 4 % of a core; the emulator is not
  cycle accurate, a real Old 3DS can be several times slower: not verified).
* Memory: the encoded clip is at most about 240 KB (60 s); padding + encryption holds two copies briefly (about 0.5 MB peak), the
  upload job one. Sim heap peak 1.85 MB for the whole session. Mic ring 192 KB, freed when leaving the screen.
* Found on the way: the DSP channel kept the "paused" state of a previous note, so a new note opened after pausing never
  played (`audio.rs`, one line).
