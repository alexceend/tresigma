# SD usage of the chat database

Measured on the real console (`/3ds/tresigma`, sizes only, after several days of use, ~35 contacts): about **0.6 MB in total**.

| Part | Measured | Grows with |
|---|---|---|
| `msg/` (chats) | 26 KB in 10 files | messages; each chat keeps at most 200 (`MAX_THREAD_MESSAGES`) |
| `ses/` (Signal sessions) | 163 KB, ~4.8 KB per contact device | contacts (each capped at 192 KB) |
| `kpk/`, `pk/`, `spk/`, `klr/` (prekeys) | ~105 KB | constant (replenished, not growing) |
| `thumb/` (photo thumbnails) | 222 KB in 9 files (~25 KB each) | photos opened |
| profiles, groups, small state | ~40 KB | contacts and groups |

Upper bound for chats: `threads x 200 x ~(150 B text + metadata)`; a text message is 100-300 B on disk (encrypted, 29 B overhead), an attachment message adds its pointer (<= 2 KB). 30 chats full of text = about 1.2 MB, 100 chats (the group cap) about 4 MB. Photos are the only thing that can really grow (about 25 KB per thumbnail); voice notes and full images are not stored.

Every message append rewrites that chat's file (write-behind journal, `docs/encrypted-storage.md`), so the cost per message is the size of the chat file (at most ~40 KB).

The Account screen (list: `Y`) shows the same breakdown for the current SD, and unlinks the device (`DELETE /v1/devices/<id>`) with the option to keep chats and photos.
