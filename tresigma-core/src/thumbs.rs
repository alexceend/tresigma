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
const MAX_IMG_BYTES: u32 = 1_536_000;
const MAX_IMG_PIXELS: u64 = 2_100_000;
const MAX_STICKER_BYTES: u32 = 400_000;

#[derive(Debug, PartialEq)]
pub enum Auto { Yes, Skip(&'static str) }

/// Whether the attachment is small enough to be fetched without being asked (else the bubble keeps its "Abrir X" box).
pub fn policy(p: &AttachmentPointer) -> Auto {
    let ct = p.content_type.as_deref().unwrap_or("").to_ascii_lowercase();
    let size = p.size.unwrap_or(0);
    match attach::kind(p) {
        Kind::Sticker => if size > MAX_STICKER_BYTES { Auto::Skip("sticker too big") } else { Auto::Yes },
        Kind::Image => {
            if !matches!(ct.as_str(), "image/jpeg" | "image/jpg" | "image/png" | "image/webp") { return Auto::Skip("format"); }
            if size > MAX_IMG_BYTES { return Auto::Skip("too many bytes"); }
            let px = p.width.unwrap_or(0) as u64 * p.height.unwrap_or(0) as u64;
            // no dimensions: only when the file itself is small
            if px > MAX_IMG_PIXELS || (px == 0 && size > 200_000) { Auto::Skip("too many pixels") } else { Auto::Yes }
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
    pub fn len(&self) -> usize { self.index().len() }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ptr(ct: &str, size: u32, w: u32, h: u32, flags: u32) -> AttachmentPointer {
        AttachmentPointer { content_type: Some(ct.into()), size: Some(size), width: Some(w), height: Some(h), flags: Some(flags), digest: Some((0..32).collect()), ..Default::default() }
    }
    #[test]
    fn policy_budgets() {
        assert_eq!(policy(&ptr("image/jpeg", 900_000, 1600, 1200, 0)), Auto::Yes);
        assert_eq!(policy(&ptr("image/jpeg", 1_000_000, 4000, 3000, 0)), Auto::Skip("too many pixels")); // 12 MP: decode would stall the UI
        assert_eq!(policy(&ptr("image/jpeg", 2_000_000, 800, 600, 0)), Auto::Skip("too many bytes"));
        assert_eq!(policy(&ptr("image/gif", 10_000, 100, 100, 0)), Auto::Skip("format"));
        assert_eq!(policy(&ptr("image/png", 300_000, 0, 0, 0)), Auto::Skip("too many pixels")); // unknown size, big file
        assert_eq!(policy(&ptr("image/png", 20_000, 0, 0, 0)), Auto::Yes);
        assert_eq!(policy(&ptr("image/webp", 30_000, 512, 512, attach::STICKER_FLAG)), Auto::Yes);
        assert_eq!(policy(&ptr("image/webp", 900_000, 512, 512, attach::STICKER_FLAG)), Auto::Skip("sticker too big"));
        assert_eq!(policy(&ptr("audio/aac", 10_000, 0, 0, 1)), Auto::Skip("not an image"));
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
    }
    #[test]
    fn sticker_pointer_is_marked_and_other_bits_kept() {
        use crate::proto::{data_message::Sticker, DataMessage};
        let d = DataMessage { sticker: Some(Sticker { emoji: Some("x".repeat(40)), data: Some(ptr("image/webp", 5, 512, 512, 0)), ..Default::default() }), ..Default::default() };
        let (emoji, enc) = attach::sticker(&d).unwrap();
        assert_eq!(emoji.chars().count(), 16);
        let p = attach::parse(&enc).unwrap();
        assert_eq!((attach::kind(&p), p.size), (Kind::Sticker, Some(5)));
        assert!(attach::sticker(&DataMessage::default()).is_none());
        assert!(attach::sticker(&DataMessage { sticker: Some(Sticker::default()), ..Default::default() }).is_none()); // pack reference without image
        // a voice flag on a sticker pointer does not matter, and a plain image is not a sticker
        assert_eq!(attach::kind(&ptr("image/webp", 5, 1, 1, 0)), Kind::Image);
    }
}
