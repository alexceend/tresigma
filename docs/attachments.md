# Attachments (images, voice notes)

- Pointer fields (Signal-Android SignalService.proto): cdnId=1 / cdnKey=15, contentType=2, key=3, size=4, digest=6, flags=8 (VOICE_MESSAGE=1), width=9, height=10, cdnNumber=14, audioWaveform=21 (bytes), audioDurationSeconds=22 (float). Only the first attachment of a message is kept; the encoded pointer (no blob) is stored in the message log (flag bit1).
- Download: second TLS connection (tls.c slot 1) to cdn/cdn2/cdn3.signal.org, `GET /attachments/<key|id>` as HTTP/1.0 (no chunked), Signal CA pinned, ECDHE-RSA suites only, 4 MiB cap (header and body), on demand when the user opens the message (X / "Abrir"). Unverified against the real CDN: never contacted.
- Pipeline (tresigma/src/media.rs): connect -> download (25 ms budget per frame) -> digest+MAC check and decrypt -> decode image (<=400x240, 64x64 thumbnail) or start playback. Each step's status is drawn before the blocking work.
- Audio: AAC-LC ADTS / M4A (faad2) and MP3 (minimp3), sniffed by magic then content type, through a 4-wave ndsp queue.
- Licenses: faad2 is GPL-2 (tresigma-audio/third_party/faad2/COPYING), compatible with the project's AGPL-3.0-or-later; minimp3 is CC0.
- Sim (`--features sim-primary`): fake Bob sends an encrypted JPEG and an AAC voice note; screenshots in docs/screens/attach_*.png.
