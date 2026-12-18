# Pre-install review: master vs 40b935a (read-only, hostile-input and data-loss pass)

Scope: `git diff 40b935a..master` over tresigma-core, tresigma, tresigma-media (vendored code only where PATCH.md says).
`cargo test --offline --lib` in tresigma-core: 70 passed. "Verified" = reproduced by a test I wrote or by a test already in the
tree that I read and confirmed covers it; "reading" = traced in code only; "suspected" = plausible, not proven.

## Ranked findings

### 1. HIGH (verified by test): VP8X wrapper defeats the WebP pixel cap, 268 MB allocation aborts the app; avatars make it a crash loop
- `tresigma-media/src/decode.rs:117-136` (`webp`) checks `d.dimensions()`, which for a VP8X file is the CANVAS size. The VP8/VP8L chunk
  inside has its own size, read later in `read_image`. VP8L is rejected ("Inconsistent image sizes") before allocating, VP8 is not:
  `third_party/image-webp/src/lossy/mod.rs:557-559` allocates `mbwidth*16*mbheight*16` (+ U, V) from the bitstream's own 14-bit
  header (up to 16383x16383 = 268 MB) before anything compares it with the canvas. Same in the ANMF path (`decoder.rs:803-834`,
  `Vp8Decoder::decode_frame` runs before the `InconsistentImageSizes` check). PATCH.md only covers the partition sizes.
- Repro (about 150 bytes): VP8X canvas 4x4 + `VP8 ` chunk whose frame header says 16383x16383. Under `ulimit -v 400000`:
  `dimensions()` returns (4,4), `decode(.., Fit(96,72))` dies with "memory allocation of 67108864 bytes failed" (Y plane 268 MB went through).
  On a 3DS this is an alloc failure = abort. Snippet (tests/hostile_tmp.rs, not committed):
  ```rust
  fn riff(c:&[u8])->Vec<u8>{let mut v=b"RIFF".to_vec();v.extend(((c.len()+4) as u32).to_le_bytes());v.extend(b"WEBP");v.extend(c);v}
  fn chunk(t:&[u8;4],d:&[u8])->Vec<u8>{let mut v=t.to_vec();v.extend((d.len() as u32).to_le_bytes());v.extend(d);if d.len()%2==1{v.push(0)}v}
  // VP8X: flags 0, canvas 4x4
  let mut x=vec![0u8,0,0,0]; x.extend(&3u32.to_le_bytes()[..3]); x.extend(&3u32.to_le_bytes()[..3]);
  let tag:u32=(1<<4)|(40<<5); let mut d=tag.to_le_bytes()[..3].to_vec(); d.extend([0x9d,0x01,0x2a]);
  d.extend(16383u16.to_le_bytes()); d.extend(16383u16.to_le_bytes()); d.extend(vec![0u8;100]);
  let mut c=chunk(b"VP8X",&x); c.extend(chunk(b"VP8 ",&d));
  tresigma_media::decode(&riff(&c), Target::Fit(96,72))   // aborts under ulimit -v 400000
  ```
  A plain (non-VP8X) WebP of the same size is correctly refused (`TooManyPixels`).
- Reachability, reading: `Bg::AvDec` (`engine.rs:~522`) decodes the avatar of ANY aci whose profile key we hold, and
  `learn_key` (`engine.rs:379`) takes the key from any incoming message, strangers included. A stranger can send one message with
  their profile key and a malicious avatar. `av_failed` is set only after decode returns, so after the abort the next launch retries
  the same avatar: crash loop until the user deletes `prof/<aci>` from the SD. Also reachable through stickers and auto-previews
  (finding 3 makes the trust gate irrelevant) and manual "Abrir".
- Fix (minimal): in the vendored `lossy/mod.rs` before the buffers at 557-559, `if (w as u64)*(h as u64) > 1<<20 { return Err(ImageTooLarge) }`
  (document in PATCH.md); and in `engine.rs` set `av_failed = true` BEFORE decoding and clear it on success (crash-loop breaker).

### 2. HIGH (reading): stale `held` / `backlog` frames are acked on a NEW websocket with the OLD request id
- `engine.rs:277` `drop_conn` clears neither `self.held` nor `self.backlog`. `held` frames (group messages waiting for a sender
  key) survive a reconnect; the server redelivers the same message with a new id, so the frame is held twice. When an SKDM arrives,
  `tick` replays both (`engine.rs:734-738`) and `handle_inner` acks with the id stored inside the OLD frame. Request ids are
  per-connection counters on Signal's server, so ack(id=5) from the dead socket can acknowledge a different message 5 of the new
  socket. If that message is one we deliberately did not ack (held, storage error) the server deletes it: permanent loss. Same
  class for `backlog` (frames queued by `request()` before the socket died; backlog existed before this range but `held` is new).
  With the user's flaky wifi the reconnect precondition is common.
- Fix: in `drop_conn` do `self.held.clear(); self.backlog.clear();` (the server redelivers everything unacked anyway, held frames were
  never acked).

### 3. HIGH (reading): the "trusted thread" gate for auto-download is trivially bypassed by a stranger
- `tresigma/src/real.rs:290` `trusted()` = `contact.display().is_some()` OR we wrote to them. `Contact::display()`
  (`profile.rs:105`) is now phone name, PROFILE name, or the E.164 from the sealed-sender certificate (`number`). Any stranger
  who messages us sealed-sender has a number in the certificate, or sets a profile name and sends their profile key; either makes the
  thread "trusted". Result: automatic download and decode of up to 1.5 MB images / 100 KiB stickers from strangers, which is exactly
  what the gate was meant to prevent (and the receipt rule in `engine.rs rcpt_allowed` uses the stricter `cn`/outgoing test, so the two
  policies disagree). Blocked and key-changed (Changed) contacts are also still trusted.
- Fix: trusted = `!c.phone.is_empty()` (phone contact name) OR outgoing message exists, AND not blocked, AND `TrustState != Changed`.
  Cheapest: reuse `Engine::rcpt_allowed` for both.

### 4. MEDIUM (reading): group sender-key deferral can drop real messages
- `group.rs MAX_DEFERRALS = 3`, counted per DELIVERY (per connection, `receive.rs:325-331`). With flaky wifi, two reconnects while the
  SKDM has not arrived (or just takes longer than 3 reconnects, e.g. a sender who needs a retry request, which we cannot send)
  => ack + drop, message gone permanently. The doc comment accepts that for hostile spam, but legitimate group messages lose the same way.
- A replayed frame that is still keyless is removed from `held` and not re-pushed (`engine.rs:342` has `!replay`, 736 takes the vec): an
  unrelated SKDM (another group's) empties `held`, so the right SKDM arriving later in the same connection will not replay it; it waits
  for the next reconnect and burns a deferral. Fix: re-push when `replay` and still held; count deferrals in days or only when the
  connection was up for > N s, or raise MAX_DEFERRALS.
- `MAX_KEYS = 256` (`group.rs:18`) evicts an arbitrary existing sender key when full (test `store_is_bounded...` confirms). Users in
  several large groups (members x groups > 256) silently lose live keys, and anyone who can reach us (SKDM is processed for any sender,
  `receive.rs:336-344`, no contact/membership check) can flush the store with 257 distribution ids. After eviction the group's messages
  hit NoSenderKeyState -> 3 deliveries -> dropped. Fix: evict only keys of senders with no group thread / oldest by mtime, raise cap, and
  ignore SKDMs from senders we have no 1:1 thread or contact with.

### 5. MEDIUM (reading): new disk writes between decrypt and ack widen the known "ratchet advanced, append failed" gap
- `receive.rs:289` documents it for `db.append`. The new code adds more writes AFTER libsignal has persisted the ratchet:
  `db.apply_timer` (353, 361), `store.cfg_set`/`set_blocked` (376, 380), `prof.update` for the number (`engine.rs:338`), `set_rcpt`/`start_expiry` for read syncs.
  Any SD error there returns `Err`, the frame is not acked, the redelivery is `DuplicatedMessage` -> acked as `Undecryptable`: message lost.
  The comment at line 351-352 ("stored before the message, so a failing disk loses nothing") is wrong in that sense. Low probability
  (SD removal/full), unrecoverable when it hits. Fix: make timer/cfg/blocked/number writes best-effort (warn, do not fail the frame), keep only `append` fallible.

### 6. MEDIUM (suspected, pre-existing path): clock skew turns sealed-sender messages into acked-and-dropped
- `receive.rs:148` validates the sender certificate against the 3DS wall clock; failure is `InvalidSealedSenderMessage`, which
  falls in `Err(e) => done(Event::Undecryptable)` (line 332): ACKED and discarded. A 3DS clock set a day or more ahead (certs live ~24 h) or
  reset makes every sealed-sender message vanish silently. Not new in this range but this is what the user hits with a wrong date.
  Fix: do not ack on "trust root/expired certificate" errors when the clock looks implausible (before the build date), or reuse the defer counter.
- Expiry uses the same clock (`store.rs wall_ms`, `engine.rs now_ms`): a clock ahead makes timed messages (only those with a
  timer) vanish early; incoming ones start when the chat opens, our phone's transcript start is clamped to `now` (safe direction when the
  clock is behind). Messages without a timer are never touched. A sync transcript with a 1 h timer is hidden immediately if the 3DS is
  > 1 h ahead of the phone. Fix: refuse to start/sweep timers while `now` is before 2025-01-01 (the build date) and show the clock warning.

### 7. LOW-MEDIUM (reading): blocked senders and key-changed senders are fully accepted
- No drop path exists for blocked contacts: their messages are stored, displayed and (via finding 3) auto-downloaded; only receipts
  honour the blocked list. This matches "never lose a message" but surprises a user who blocked someone on the phone. Document or hide threads of blocked ACIs.
- `Ok(Parsed::Blocked)` replaces the whole list from any own-account sync from another device: fine.

### 8. LOW (reading): key-change trust logic
- Receiving always trusted, sending blocked until `approve` is Signal-Android's rule (SignalBaseIdentityKeyStore) and sender identity is
  certificate-bound (server-signed) so a stranger cannot trigger it for someone else's ACI. I found no way for an attacker to exploit it.
  Notes: (a) `observe` (`store.rs ~203`) clears `pending` silently when the OLD approved key shows up again, with no UI event; (b) the one-tap
  "Aprobar" button shares the screen region of Send (`ui/mod.rs:~375`), approving without opening the safety number is by design but easy to hit;
  (c) a truncated `trust/<aci>` file parses as `approved: None` and is re-seeded by TOFU from the next key (tmp+rename makes this very unlikely);
  (d) `trust/<aci>.probe` is written on every received key-change frame and never removed (file name leaks nothing new, content is 1 byte).
- Migration rid/* -> trust/*: `trust()` seeds `approved` from `rid/<aci>.<dev>` when no trust file exists, and writes `trust/<aci>`
  on the first message (`observe`, `get(...).is_none()` branch). The test `legacy_rid_seeds_trust_and_the_rules_match_signal_android`
  covers an old-format store. `rid/*` keeps being written, so a downgrade still works. Verified.

### 9. LOW (reading): privacy on the SD
- Everything new (`trust/`, `sk/`, `tt/`, `cn`, `cfg`, `blocked`, `skdefer`, `thumb/`, contact `number`) goes through `put` -> `EncStorage`, so
  content is encrypted; only `keys`, `settings`, `unlock_fails` are plain. File NAMES remain plaintext and now include
  `trust/<aci>`, `sk/<aci>.<dev>.<distid>`, `tt/<thread>`, `thumb/<12 bytes of attachment digest>` (same exposure class as `msg/<aci>`, now larger).
- `diag.txt` (plaintext) is redacted by `redact_diag`: UUIDs -> `<id>`, digit runs >= 6 -> `<num>`, text after `password=` cut, 48 KiB
  cap. Covered: ACIs, server guids, E.164, timestamps. Not covered: a UUID that follows a digit run (the run swallows its first digits),
  dotted IPv4 addresses (runs of < 6), and the activity metadata itself (frame counters, "group msg", "call", "identity changed", receipt
  counts) written on every change. No message content, names or numbers are written anywhere I could find (Event labels are static strings).
- Phone-number fallback (`Contact.number`) is stored encrypted and shown as the display name when nothing better exists; it is never logged.

### 10. LOW (reading): other hostile-input notes
- `MessageDb` record format: old records load unchanged (bit 7 of flags and bit 31 of len were free: bodies are capped at 8 KiB; test
  `expiry_trailer_roundtrips...old_records_load_unchanged` covers old record, truncated trailer, every flag combination). Truncated
  tail ends the log; no allocation is driven by the stored lengths beyond the file size. `ses/*`, `pc/*` code paths are untouched in the diff. Verified.
- `msg/g-<hash>` threads are created for any group master key a sender invents (no membership check): unbounded small files on the SD
  from a stranger. Cap the number of threads or require a prior SKDM from a known member.
- Thumbnail cache id = first 12 bytes of the sender-supplied `digest`: a sender who knows another attachment's digest can alias its cache
  entry or make `remove` on expiry delete it. Cosmetic.
- Manual open ("Abrir") still uses `decode` with `MAX_PIXELS = 16 M`: a 16000000x1 PNG allocates a 48 MB row (`decode.rs png()`); user-initiated only.
- Receipt defaults changed on purpose: delivery receipts now go only to phone contacts or threads we wrote in, none to blocked or
  key-changed peers; read receipts follow user settings > phone Configuration > link-time value > on. Users who linked with read receipts
  off previously sent them anyway; now they are not sent. Expected, but a visible change.
- `sim-primary` root is behind the feature, and `scripts/check-release.sh` checks it is not in the release feature set. OK.

## What I did not check
UI drawing code, sim_net.rs, jpeg-decoder/png crates, libsignal internals, the AES/HMAC attachment path, and on-hardware memory
(only host `ulimit -v`). No traffic was sent anywhere.
