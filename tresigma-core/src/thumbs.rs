//! Chat previews: which attachments are fetched on their own, and the on-device cache of the decoded thumbnails.
//! The cache lives in the (encrypted) `Storage`: `thumb/<id>` = w u8 | h u8 | RGB888, `thumb/index` = 12-byte ids, oldest first.
//! `id` = hex of the first 12 bytes of the attachment digest (SHA-256 of the encrypted blob: unique per upload, not secret).
use crate::{attach::{self, Kind}, proto::AttachmentPointer, store::{get, put, Shared, Storage}};

/// Preview box (images) and sticker box.
pub const PREVIEW: (u16, u16) = (96, 72);
pub const STICKER: (u16, u16) = (96, 96);
/// Newest image/sticker messages of an opened chat that are fetched automatically.
pub const MAX_AUTO: usize = 12;
/// Cache capacity: 96 x <= 96x96x3 B = 2.6 MB worst case (images are <= 96x72: 2.0 MB).
pub const MAX_ENTRIES: usize = 96;
const ID: usize = 12;
/// Auto-fetch budget (ARM11 @ 267 MHz: a 2 MP JPEG decodes in ~2 s even with DCT downscaling, a WebP sticker in 0.7 s).
/// Stickers follow Signal (<= 100 KiB encrypted). The pointer's `size`/`width`/`height` are the SENDER's claims: `size` only
/// pre-filters, the real limits are `Limits` (hard byte cap while downloading, pixel cap on the decoded image's own header).
const MAX_IMG_BYTES: u32 = 1_536_000;
const MAX_STICKER_BYTES: u32 = 102_400;
const MAX_IMG_PIXELS: u32 = 2_100_000;
const MAX_STICKER_PIXELS: u32 = 600_000;
/// The encrypted blob is IV (16) + padding (<= 16) + MAC (32) longer than the plaintext.
const OVERHEAD: usize = 96;

#[derive(Debug, PartialEq)]
pub enum Auto { Yes, Skip(&'static str) }

/// Enforced limits of an automatic preview of this attachment: (max downloaded bytes, max decoded pixels).
pub fn limits(p: &AttachmentPointer) -> (usize, u32) {
    if attach::kind(p) == Kind::Sticker { (MAX_STICKER_BYTES as usize + OVERHEAD, MAX_STICKER_PIXELS) } else { (MAX_IMG_BYTES as usize + OVERHEAD, MAX_IMG_PIXELS) }
}

/// Whether the attachment is fetched without being asked: only in a trusted conversation (a contact we know: saved name, or one we
/// have written to) and within budget. Else the bubble keeps its "Abrir X" box.
pub fn policy(p: &AttachmentPointer, trusted: bool) -> Auto {
    if !trusted { return Auto::Skip("untrusted thread"); }
    let ct = p.content_type.as_deref().unwrap_or("").to_ascii_lowercase();
    let size = p.size.unwrap_or(0);
    match attach::kind(p) {
        Kind::Sticker => if size > MAX_STICKER_BYTES { Auto::Skip("sticker too big") } else { Auto::Yes },
        Kind::Image => {
            if !matches!(ct.as_str(), "image/jpeg" | "image/jpg" | "image/png" | "image/webp") { return Auto::Skip("format"); }
            if size > MAX_IMG_BYTES { Auto::Skip("too many bytes") } else { Auto::Yes }
        }
        _ => Auto::Skip("not an image"),
    }
}

/// Cache id of a pointer; None without a digest.
pub fn id(p: &AttachmentPointer) -> Option<String> {
    let d = p.digest.as_deref().filter(|d| d.len() == 32)?;
    Some(d[..ID].iter().map(|b| format!("{b:02x}")).collect())
}

pub struct ThumbDb<S>(Shared<S>);
impl<S: Storage> ThumbDb<S> {
    pub fn new(st: Shared<S>) -> Self { Self(st) }
    fn index(&self) -> Vec<String> {
        let b = get(&self.0, "thumb/index").ok().flatten().unwrap_or_default();
        b.chunks_exact(ID).map(|c| c.iter().map(|x| format!("{x:02x}")).collect()).collect()
    }
    fn set_index(&self, v: &[String]) {
        let b: Vec<u8> = v.iter().filter_map(|s| (0..ID).map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()).collect::<Option<Vec<u8>>>()).flatten().collect();
        let _ = put(&self.0, "thumb/index", &b);
    }
    /// (w, h, RGB888); None if absent or damaged.
    pub fn get(&self, id: &str) -> Option<(u16, u16, Vec<u8>)> {
        if id.len() != ID * 2 || !id.bytes().all(|c| c.is_ascii_hexdigit()) { return None; }
        let b = get(&self.0, &format!("thumb/{id}")).ok().flatten()?;
        let (w, h) = (*b.first()? as usize, *b.get(1)? as usize);
        (w > 0 && h > 0 && b.len() == 2 + w * h * 3).then(|| (w as u16, h as u16, b[2..].to_vec()))
    }
    /// Store a thumbnail and drop the oldest ones beyond `MAX_ENTRIES`.
    pub fn put(&self, id: &str, w: u16, h: u16, rgb: &[u8]) {
        if id.len() != ID * 2 || w == 0 || h == 0 || w > 255 || h > 255 || rgb.len() != w as usize * h as usize * 3 { return; }
        let mut e = vec![w as u8, h as u8];
        e.extend_from_slice(rgb);
        if put(&self.0, &format!("thumb/{id}"), &e).is_err() { return; }
        let mut idx = self.index();
        idx.retain(|x| x != id);
        idx.push(id.to_string());
        while idx.len() > MAX_ENTRIES { let old = idx.remove(0); let _ = self.0.borrow_mut().remove(&format!("thumb/{old}")); }
        self.set_index(&idx);
    }
    /// Delete one cached thumbnail (an expired/deleted message must not leave its photo on the SD).
    pub fn remove(&self, id: &str) {
        if id.len() != ID * 2 || !id.bytes().all(|c| c.is_ascii_hexdigit()) { return; }
        let _ = self.0.borrow_mut().remove(&format!("thumb/{id}"));
        let mut idx = self.index();
        idx.retain(|x| x != id);
        self.set_index(&idx);
    }
    pub fn len(&self) -> usize { self.index().len() }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ptr(ct: &str, size: u32, w: u32, h: u32, flags: u32) -> AttachmentPointer {
        AttachmentPointer { content_type: Some(ct.into()), size: Some(size), width: Some(w), height: Some(h), flags: Some(flags), digest: Some((0..32).collect()), ..Default::default() }
    }
    #[test]
    fn policy_budgets_and_trust() {
        assert_eq!(policy(&ptr("image/jpeg", 900_000, 1600, 1200, 0), true), Auto::Yes);
        assert_eq!(policy(&ptr("image/jpeg", 900_000, 1600, 1200, 0), false), Auto::Skip("untrusted thread")); // unknown sender: no automatic traffic
        assert_eq!(policy(&ptr("image/jpeg", 2_000_000, 800, 600, 0), true), Auto::Skip("too many bytes"));
        assert_eq!(policy(&ptr("image/gif", 10_000, 100, 100, 0), true), Auto::Skip("format"));
        // width/height are only hints: a tiny claim does not buy anything, a huge one does not forbid (the header decides later)
        assert_eq!(policy(&ptr("image/png", 20_000, 1, 1, 0), true), Auto::Yes);
        assert_eq!(policy(&ptr("image/png", 20_000, 60_000, 60_000, 0), true), Auto::Yes);
        assert_eq!(policy(&ptr("image/webp", 100_000, 512, 512, attach::STICKER_FLAG), true), Auto::Yes);
        assert_eq!(policy(&ptr("image/webp", 102_401, 512, 512, attach::STICKER_FLAG), true), Auto::Skip("sticker too big")); // Signal's 100 KiB
        assert_eq!(policy(&ptr("audio/aac", 10_000, 0, 0, 1), true), Auto::Skip("not an image"));
        assert!(limits(&ptr("image/webp", 1, 1, 1, attach::STICKER_FLAG)).0 < 103_000 && limits(&ptr("image/jpeg", 1, 1, 1, 0)).0 > 1_536_000);
    }
    #[test]
    fn cache_roundtrip_eviction_and_damage() {
        let t = crate::e2e::Tmp::new("thumbs");
        let st: Shared<_> = std::rc::Rc::new(std::cell::RefCell::new(t.fs()));
        let db = ThumbDb::new(st.clone());
        let ids: Vec<String> = (0..MAX_ENTRIES + 5).map(|i| { let mut p = ptr("image/jpeg", 1, 1, 1, 0); p.digest = Some(vec![i as u8 + 1; 32]); id(&p).unwrap() }).collect();
        assert_eq!(db.get(&ids[0]), None);
        for (i, id) in ids.iter().enumerate() { db.put(id, 2, 1, &[i as u8; 6]); }
        assert_eq!(db.len(), MAX_ENTRIES);
        assert_eq!(db.get(&ids[0]), None); // oldest evicted, file removed
        assert!(st.borrow().read(&format!("thumb/{}", ids[0])).unwrap().is_none());
        assert_eq!(db.get(&ids[MAX_ENTRIES + 4]), Some((2, 1, vec![(MAX_ENTRIES + 4) as u8; 6])));
        // re-putting an old id refreshes it instead of duplicating
        db.put(&ids[10], 1, 1, &[9, 9, 9]);
        assert_eq!(db.len(), MAX_ENTRIES);
        // truncated entry / bad ids / bad sizes are ignored
        st.borrow_mut().write(&format!("thumb/{}", ids[20]), &[4, 4, 1, 2]).unwrap();
        assert_eq!(db.get(&ids[20]), None);
        assert_eq!(db.get("../../etc"), None);
        db.put(&ids[30], 300, 1, &[0; 900]);
        db.put("zz", 1, 1, &[0; 3]);
        assert_eq!(db.len(), MAX_ENTRIES);
        let last = &ids[MAX_ENTRIES + 4];
        db.remove(last);
        assert!(db.get(last).is_none() && db.len() == MAX_ENTRIES - 1, "remove drops file and index entry");
    }
    #[test]
    fn sticker_pointer_is_marked_and_other_bits_kept() {
        use crate::proto::{data_message::Sticker, DataMessage};
        let full = |s: Sticker| DataMessage { sticker: Some(s), ..Default::default() };
        let ok = Sticker { emoji: Some("x\u{0}\u{202e}y".repeat(40)), data: Some(ptr("image/webp", 5, 512, 512, 0)), pack_id: Some(vec![1; 16]), pack_key: Some(vec![2; 32]), sticker_id: Some(0) };
        let (emoji, enc) = attach::sticker(&full(ok.clone())).unwrap();
        assert_eq!(emoji, "xyxyxyxy"); // controls and bidi overrides dropped, <= 8 chars
        // E5: every Signal-required field must be there, with the right sizes
        for bad in [Sticker { pack_id: None, ..ok.clone() }, Sticker { pack_id: Some(vec![1; 15]), ..ok.clone() }, Sticker { pack_key: Some(vec![2; 31]), ..ok.clone() },
                    Sticker { pack_key: None, ..ok.clone() }, Sticker { sticker_id: None, ..ok.clone() }, Sticker { data: None, ..ok.clone() }] {
            assert!(attach::sticker(&full(bad)).is_none());
        }
        let d = full(ok);
        let p = attach::parse(&enc).unwrap();
        assert_eq!((attach::kind(&p), p.size), (Kind::Sticker, Some(5)));
        assert!(attach::sticker(&DataMessage::default()).is_none());
        // E1: the marker is never taken from the wire: an ordinary attachment with bit 30 (and any other unknown bit) is stored without it
        let evil = ptr("image/jpeg", 5, 1, 1, attach::STICKER_FLAG | 1 << 5 | 8);
        let kept = attach::parse(&attach::clean(&evil)).unwrap();
        assert_eq!((kept.flags, attach::kind(&kept)), (Some(8), Kind::Image));
        // ... and a sticker's own `data` pointer cannot smuggle other local bits either
        let mut st = Sticker { data: Some(ptr("image/webp", 5, 1, 1, 1 << 29)), pack_id: Some(vec![1; 16]), pack_key: Some(vec![2; 32]), sticker_id: Some(1), ..Default::default() };
        let sp = attach::parse(&attach::sticker(&full(st.clone())).unwrap().1).unwrap();
        assert_eq!(sp.flags, Some(attach::STICKER_FLAG));
        st.data = None;
        assert!(attach::sticker(&full(st)).is_none());
        // a voice flag on a sticker pointer does not matter, and a plain image is not a sticker
        assert_eq!(attach::kind(&ptr("image/webp", 5, 1, 1, 0)), Kind::Image);
    }
}
