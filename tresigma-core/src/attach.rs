//! Attachment support, pure logic: pointer metadata, CDN URL building, a bounded HTTP/1.0 response reader, audio sniffing.
//! Crypto/decode live in tresigma-media; sockets in the app's TLS shim (`engine::Net::dl_*`). Unverified against the real CDN.
use crate::proto::AttachmentPointer;
use prost::Message as _;

/// Same value as `tresigma_media::MAX_ATTACHMENT`: cap on the downloaded (encrypted) blob.
pub const CAP: usize = 4 << 20;
const MAX_HEAD: usize = 8192;

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Kind { Image, Voice, Audio, Sticker, Other }

pub fn parse(b: &[u8]) -> Option<AttachmentPointer> { AttachmentPointer::decode(b).ok() }

/// Local marker in the STORED copy of a sticker's `data` pointer (Signal defines flags 1, 2, 8 only): the message record format
/// stays as is, the kind rides inside the pointer. Never sent anywhere.
pub const STICKER_FLAG: u32 = 1 << 30;

/// Flags that Signal defines (VOICE_MESSAGE, BORDERLESS, GIF). Everything else on the wire is dropped: the sender must not
/// be able to set `STICKER_FLAG` (or any future local bit) on an ordinary attachment.
const WIRE_FLAGS: u32 = 1 | 2 | 8;

/// Encoded pointer of an ordinary attachment, as stored: wire flags masked.
pub fn clean(p: &AttachmentPointer) -> Vec<u8> {
    let mut p = p.clone();
    p.flags = Some(p.flags.unwrap_or(0) & WIRE_FLAGS);
    p.encode_to_vec()
}

/// Emoji of a sticker as shown/stored: no control/format characters except ZWJ and VS16, at most 8 chars (about one grapheme).
fn clean_emoji(e: &str) -> String {
    e.chars().filter(|c| !c.is_control() && (!matches!(*c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0xFEFF) )).take(8).collect()
}

/// `(emoji, encoded pointer marked as sticker)` of a `DataMessage.sticker`. Like Signal-Android it needs packId (16 B), packKey (32 B),
/// stickerId and `data`; anything less is not a sticker. The marker is set here only, never taken from the wire.
pub fn sticker(d: &crate::proto::DataMessage) -> Option<(String, Vec<u8>)> {
    let s = d.sticker.as_ref()?;
    if s.pack_id.as_ref().map(Vec::len) != Some(16) || s.pack_key.as_ref().map(Vec::len) != Some(32) || s.sticker_id.is_none() { return None; }
    let mut p = s.data.clone()?;
    p.flags = Some((p.flags.unwrap_or(0) & WIRE_FLAGS) | STICKER_FLAG);
    Some((clean_emoji(s.emoji.as_deref().unwrap_or("")), p.encode_to_vec()))
}

pub fn kind(p: &AttachmentPointer) -> Kind {
    let ct = p.content_type.as_deref().unwrap_or("").to_ascii_lowercase();
    if p.flags.unwrap_or(0) & STICKER_FLAG != 0 { Kind::Sticker }
    else if p.flags.unwrap_or(0) & 1 != 0 && !ct.starts_with("image/") { Kind::Voice }
    else if ct.starts_with("image/") { Kind::Image }
    else if ct.starts_with("audio/") { Kind::Audio }
    else { Kind::Other }
}
pub fn label(k: Kind) -> &'static str {
    match k { Kind::Image => "[Foto]", Kind::Voice => "[Nota de voz]", Kind::Audio => "[Audio]", Kind::Sticker => "[Sticker]", Kind::Other => "[Adjunto]" }
}
pub fn dur_ms(p: &AttachmentPointer) -> u32 { (p.audio_duration_seconds.unwrap_or(0.0).clamp(0.0, 3600.0) * 1000.0) as u32 }

/// `n` bars (0..=255) from the sender's waveform (max over each slice); empty if the sender sent none.
pub fn bars(w: &[u8], n: usize) -> Vec<u8> {
    if w.is_empty() || n == 0 { return vec![]; }
    (0..n).map(|i| { let (a, b) = (i * w.len() / n, ((i + 1) * w.len() / n).max(i * w.len() / n + 1)); w[a..b.min(w.len())].iter().copied().max().unwrap_or(0) }).collect()
}

pub fn host(cdn_number: u32) -> Option<&'static str> {
    match cdn_number { 0 | 1 => Some("cdn.signal.org"), 2 => Some("cdn2.signal.org"), 3 => Some("cdn3.signal.org"), _ => None }
}

/// `/attachments/<cdnKey>` or `/attachments/<cdnId>`; the key is charset-checked because it goes into a request line.
pub fn path(p: &AttachmentPointer) -> Result<String, &'static str> {
    use crate::proto::attachment_pointer::AttachmentIdentifier as I;
    match &p.attachment_identifier {
        Some(I::CdnKey(k)) if !k.is_empty() && k.len() <= 128 && !k.contains("..") && k.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_./".contains(&c)) && !k.starts_with('/') => Ok(format!("/attachments/{k}")),
        Some(I::CdnId(id)) if *id != 0 => Ok(format!("/attachments/{id}")),
        _ => Err("adjunto sin identificador valido"),
    }
}

/// Host + request bytes for the pointer, after cheap sanity checks (so nothing is downloaded that cannot be decrypted).
pub fn plan(p: &AttachmentPointer) -> Result<(&'static str, Vec<u8>), String> {
    let h = host(p.cdn_number.unwrap_or(0)).ok_or("CDN desconocida")?;
    if p.key.as_deref().map_or(0, <[u8]>::len) != 64 || p.digest.as_deref().map_or(0, <[u8]>::len) != 32 { return Err("adjunto sin clave/digest".into()); }
    if p.size.unwrap_or(0) as usize > CAP { return Err("adjunto demasiado grande".into()); }
    Ok((h, format!("GET {} HTTP/1.0\r\nHost: {h}\r\nUser-Agent: tresigma/0.1\r\nAccept: */*\r\n\r\n", path(p)?).into_bytes()))
}

/// `GET <path> HTTP/1.0` to a CDN host (profile avatars: `/profiles/...`; `path` must already be charset-checked).
pub fn get_request(host: &str, path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: tresigma/0.1\r\nAccept: */*\r\n\r\n").into_bytes()
}

/// Incremental HTTP response reader with a hard body cap. Requires 200 and no chunked encoding (we ask for HTTP/1.0).
pub struct Http { buf: Vec<u8>, head: bool, want: Option<usize>, cap: usize }
impl Http {
    pub fn new(cap: usize) -> Self { Http { buf: vec![], head: false, want: None, cap } }
    /// Ok(true) = body complete.
    pub fn feed(&mut self, d: &[u8]) -> Result<bool, String> {
        self.buf.extend_from_slice(d);
        if !self.head {
            let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) else {
                return if self.buf.len() > MAX_HEAD { Err("cabecera HTTP demasiado larga".into()) } else { Ok(false) };
            };
            let head = String::from_utf8_lossy(&self.buf[..end]).to_ascii_lowercase();
            let mut lines = head.lines();
            let st = lines.next().unwrap_or("");
            if !(st.starts_with("http/1.") && st.split(' ').nth(1) == Some("200")) { return Err(format!("CDN: {}", st.chars().take(40).collect::<String>())); }
            for l in lines {
                if let Some(v) = l.strip_prefix("content-length:") { self.want = Some(v.trim().parse().map_err(|_| "Content-Length invalido")?); }
                if l.starts_with("transfer-encoding:") && l.contains("chunked") { return Err("chunked no soportado".into()); }
            }
            self.buf.drain(..end);
            self.head = true;
        }
        if self.want.is_some_and(|w| w > self.cap) || self.buf.len() > self.cap { return Err("adjunto demasiado grande".into()); }
        Ok(self.want.is_some_and(|w| self.buf.len() >= w))
    }
    /// Connection closed: fine only if the length (when known) was reached.
    pub fn eof(&self) -> Result<(), String> {
        if self.head && self.want.is_none_or(|w| self.buf.len() >= w) { Ok(()) } else { Err("descarga truncada".into()) }
    }
    pub fn progress(&self) -> (usize, Option<usize>) { (self.buf.len(), self.want) }
    pub fn into_body(mut self) -> Vec<u8> { if let Some(w) = self.want { self.buf.truncate(w); } self.buf }
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Fmt { Adts, M4a, Mp3 }
/// Magic first, then the content type as a hint.
pub fn sniff(d: &[u8], content_type: &str) -> Option<Fmt> {
    if d.len() >= 12 && &d[4..8] == b"ftyp" { return Some(Fmt::M4a); }
    if d.starts_with(b"ID3") { return Some(Fmt::Mp3); }
    if d.len() >= 4 && d[0] == 0xFF && d[1] & 0xE0 == 0xE0 {
        // ADTS: 12-bit sync + layer 00; MP3: 11-bit sync + layer 01..11
        return Some(if d[1] & 0xF6 == 0xF0 { Fmt::Adts } else { Fmt::Mp3 });
    }
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("mpeg") || ct.contains("mp3") { Some(Fmt::Mp3) } else if ct.contains("aac") { Some(Fmt::Adts) } else if ct.contains("mp4") || ct.contains("m4a") { Some(Fmt::M4a) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::attachment_pointer::AttachmentIdentifier as I;
    fn ptr() -> AttachmentPointer {
        AttachmentPointer { attachment_identifier: Some(I::CdnKey("abc_DEF-1/2".into())), key: Some(vec![1; 64]), digest: Some(vec![2; 32]), size: Some(1000), cdn_number: Some(2),
            content_type: Some("image/jpeg".into()), ..Default::default() }
    }
    #[test]
    fn pointer_roundtrip_and_fields() {
        let mut p = ptr();
        p.flags = Some(1); p.content_type = Some("audio/aac".into()); p.audio_waveform = Some(vec![1, 2, 3]); p.audio_duration_seconds = Some(2.5);
        let q = parse(&p.encode_to_vec()).unwrap();
        assert_eq!((kind(&q), dur_ms(&q), q.audio_waveform.unwrap()), (Kind::Voice, 2500, vec![1, 2, 3]));
        assert_eq!(kind(&ptr()), Kind::Image);
        // wire numbers: cdnKey=15 (tag 0x7a), contentType=2 (0x12), key=3 (0x1a), digest=6 (0x32), cdnNumber=14 (0x70), waveform=21 (0xaa 0x01), duration=22 float (0xb5 0x01)
        let raw = p.encode_to_vec();
        for t in [&[0x7a][..], &[0x12], &[0x1a], &[0x32], &[0x70], &[0xaa, 0x01], &[0xb5, 0x01]] { assert!(raw.windows(t.len()).any(|w| w == t), "{t:x?}"); }
    }
    #[test]
    fn plan_checks() {
        let (h, r) = plan(&ptr()).unwrap();
        assert_eq!(h, "cdn2.signal.org");
        assert!(String::from_utf8(r).unwrap().starts_with("GET /attachments/abc_DEF-1/2 HTTP/1.0\r\nHost: cdn2.signal.org\r\n"));
        let mut p = ptr(); p.attachment_identifier = Some(I::CdnKey("a b\r\n".into())); assert!(plan(&p).is_err());
        p.attachment_identifier = Some(I::CdnKey("../x".into())); assert!(plan(&p).is_err());
        p.attachment_identifier = Some(I::CdnId(77)); assert_eq!(path(&p).unwrap(), "/attachments/77");
        let mut p = ptr(); p.cdn_number = Some(9); assert!(plan(&p).is_err());
        let mut p = ptr(); p.size = Some(CAP as u32 + 1); assert!(plan(&p).is_err());
        let mut p = ptr(); p.key = Some(vec![0; 32]); assert!(plan(&p).is_err());
    }
    #[test]
    fn http_cap_and_framing() {
        let mut h = Http::new(100);
        assert_eq!(h.feed(b"HTTP/1.0 200 OK\r\nContent-Le"), Ok(false));
        assert_eq!(h.feed(b"ngth: 5\r\n\r\nab"), Ok(false));
        assert_eq!(h.progress(), (2, Some(5)));
        assert_eq!(h.feed(b"cdeEXTRA"), Ok(true));
        assert_eq!(h.into_body(), b"abcde");
        // too big by header, before any body arrives
        assert!(Http::new(100).feed(b"HTTP/1.1 200 OK\r\ncontent-length: 101\r\n\r\n").is_err());
        // no length: bounded while reading, ends at EOF
        let mut h = Http::new(10);
        assert_eq!(h.feed(b"HTTP/1.0 200 OK\r\n\r\n12345"), Ok(false));
        assert!(h.eof().is_ok());
        assert!(h.feed(b"678901").is_err());
        // truncated, non-200, chunked
        let mut h = Http::new(10); h.feed(b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nab").unwrap();
        assert!(h.eof().is_err());
        assert!(Http::new(10).feed(b"HTTP/1.1 404 Not Found\r\n\r\n").is_err());
        assert!(Http::new(10).feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
        assert!(Http::new(10).feed(&vec![b'x'; 9000]).is_err());
    }
    #[test]
    fn sniffing_and_bars() {
        assert_eq!(sniff(&[0xFF, 0xF1, 0x50, 0x80], ""), Some(Fmt::Adts));
        assert_eq!(sniff(&[0xFF, 0xFB, 0x90, 0x00], ""), Some(Fmt::Mp3));
        assert_eq!(sniff(b"ID3\x04\0\0\0\0\0\0", ""), Some(Fmt::Mp3));
        assert_eq!(sniff(b"\0\0\0\x20ftypM4A \0\0", "audio/aac"), Some(Fmt::M4a));
        assert_eq!(sniff(b"zzzz", "audio/mpeg"), Some(Fmt::Mp3));
        assert_eq!(sniff(b"zzzz", "video/webm"), None);
        assert_eq!(bars(&[1, 9, 3, 4], 2), vec![9, 4]);
        assert_eq!(bars(&[5], 4).len(), 4);
        assert!(bars(&[], 4).is_empty());
    }
}
