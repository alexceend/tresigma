//! Attachment upload (Signal "v4" resumable upload), pure logic plus a small job driven through `engine::Net`.
//! Flow, from Signal-Android CdnApi.kt and libsignal-service-rs cdn.rs (docs/voice-send.md section 2):
//! 1. `GET /v4/attachments/form/upload?uploadLength=N` over the authenticated websocket -> `Form`.
//! 2. `POST <signedUploadLocation>` (Content-Length 0) on the CDN socket -> `Location` of the resumable upload.
//! 3. cdn3: `PATCH` (TUS) / cdn2: `PUT` (Content-Range) with the whole encrypted blob.
//! Only `attach::host(cdn)` (pinned CA) is ever contacted: the host of the URLs the server hands out is ignored and only
//! path + query are used, like Android does. Unverified against the real CDN: never contacted.
use crate::{
    attach,
    engine::{Engine, Net},
    proto::{attachment_pointer::AttachmentIdentifier, AttachmentPointer},
    store::Storage,
};
use std::time::{Duration, Instant};

/// Largest plaintext we upload (a 60 s voice note is ~240 KB at 32 kbit/s).
pub const MAX_BLOB: usize = 1 << 20;
const CHUNK: usize = 16 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

/// Signal's size buckets (`PaddingInputStream.getPaddedSize`): the receiver truncates to the pointer's `size`.
pub fn padded_size(n: usize) -> usize {
    let p = 1.05f64.powf(((n.max(1) as f64).ln() / 1.05f64.ln()).ceil()).floor() as usize;
    p.max(541)
}

pub fn form_path(blob_len: usize) -> String { format!("/v4/attachments/form/upload?uploadLength={blob_len}") }

#[derive(Debug, Clone, PartialEq)]
pub struct Form {
    pub cdn: u32,
    pub key: String,
    /// Form headers as sent by the server, minus the ones we set ourselves.
    pub headers: Vec<(String, String)>,
    /// Path + query of `signedUploadLocation`.
    pub loc: String,
}

fn safe_text(s: &str, max: usize) -> bool { s.len() <= max && s.bytes().all(|c| (0x20..0x7f).contains(&c)) }

/// `https://host/path?q` or `/path?q` -> `/path?q` (host dropped on purpose, see the module doc).
fn url_path(u: &str) -> Result<String, String> {
    let rest = u.strip_prefix("https://").map(|r| r.find('/').map_or("", |i| &r[i..])).or_else(|| u.starts_with('/').then_some(u)).ok_or("URL de subida invalida")?;
    if !rest.starts_with('/') || rest.contains(' ') || !safe_text(rest, 1024) { return Err("URL de subida invalida".into()); }
    Ok(rest.to_string())
}

pub fn parse_form(status: u16, body: &[u8]) -> Result<Form, String> {
    match status { 200 => {}, 413 => return Err("audio demasiado grande para Signal".into()), s => return Err(format!("formulario de subida: HTTP {s}")) }
    let j: serde_json::Value = serde_json::from_slice(body).map_err(|_| "formulario de subida ilegible")?;
    let cdn = j["cdn"].as_u64().filter(|c| matches!(c, 2 | 3)).ok_or("CDN de subida no soportada")? as u32;
    let key = j["key"].as_str().filter(|k| !k.is_empty() && k.len() <= 128 && !k.contains("..") && k.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_./".contains(&c))).ok_or("clave de subida invalida")?.to_string();
    let loc = url_path(j["signedUploadLocation"].as_str().ok_or("sin URL de subida")?)?;
    let mut headers = vec![];
    for (k, v) in j["headers"].as_object().ok_or("sin cabeceras de subida")? {
        let v = v.as_str().ok_or("cabecera de subida invalida")?;
        if k.is_empty() || !k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') || !safe_text(v, 1024) { return Err("cabecera de subida invalida".into()); }
        // ours: connection framing, and the per-protocol ones set below
        if ["host", "content-length", "content-type", "connection", "tus-resumable", "upload-length", "upload-offset", "upload-defer-length", "content-range", "user-agent"].contains(&k.to_ascii_lowercase().as_str()) { continue; }
        headers.push((k.clone(), v.to_string()));
    }
    Ok(Form { cdn, key, headers, loc })
}

fn request(verb: &str, path: &str, host: &str, hdrs: &[(String, String)], extra: &[(&str, String)]) -> Vec<u8> {
    let mut r = format!("{verb} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: tresigma/0.1\r\nConnection: close\r\n");
    for (k, v) in hdrs { r.push_str(&format!("{k}: {v}\r\n")); }
    for (k, v) in extra { r.push_str(&format!("{k}: {v}\r\n")); }
    r.push_str("\r\n");
    r.into_bytes()
}

/// Step 2: host + request head (no body).
pub fn create_request(f: &Form) -> Result<(&'static str, Vec<u8>), String> {
    let host = attach::host(f.cdn).ok_or("CDN desconocida")?;
    let extra: Vec<(&str, String)> = if f.cdn == 2 { vec![("Content-Length", "0".into()), ("Content-Type", "application/octet-stream".into())] }
        else { vec![("Content-Length", "0".into()), ("Upload-Defer-Length", "1".into()), ("Tus-Resumable", "1.0.0".into())] };
    Ok((host, request("POST", &f.loc, host, &f.headers, &extra)))
}

/// Step 3: request head for a whole-blob upload of `n` bytes at offset 0 (resume is not implemented: shortcut, a failed upload restarts).
pub fn upload_request(f: &Form, resume_loc: &str, n: usize) -> Result<(&'static str, Vec<u8>), String> {
    let host = attach::host(f.cdn).ok_or("CDN desconocida")?;
    Ok((host, if f.cdn == 2 {
        request("PUT", resume_loc, host, &[], &[("Content-Range", format!("bytes 0-{}/{n}", n - 1)), ("Content-Length", n.to_string())])
    } else {
        request("PATCH", resume_loc, host, &f.headers, &[("Tus-Resumable", "1.0.0".into()), ("Upload-Offset", "0".into()), ("Upload-Length", n.to_string()),
            ("Content-Type", "application/offset+octet-stream".into()), ("Content-Length", n.to_string())])
    }))
}

#[derive(Debug, PartialEq)]
pub struct Resp { pub status: u16, /** names lowercased */ pub headers: Vec<(String, String)> }
impl Resp { pub fn header(&self, n: &str) -> Option<&str> { self.headers.iter().find(|h| h.0 == n).map(|h| h.1.as_str()) } }

/// Reads just the status line and headers of a response (the body of POST/PATCH/PUT answers is irrelevant).
#[derive(Default)]
pub struct Head(Vec<u8>);
impl Head {
    pub fn feed(&mut self, d: &[u8]) -> Result<Option<Resp>, String> {
        self.0.extend_from_slice(d);
        loop {
            let Some(end) = self.0.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) else {
                return if self.0.len() > 8192 { Err("cabecera HTTP demasiado larga".into()) } else { Ok(None) };
            };
            let head = String::from_utf8_lossy(&self.0[..end]).into_owned();
            let mut lines = head.lines();
            let st = lines.next().unwrap_or("");
            let status: u16 = st.strip_prefix("HTTP/1.").and_then(|s| s.split(' ').nth(1)).and_then(|s| s.parse().ok()).ok_or("respuesta HTTP invalida")?;
            if status == 100 { self.0.drain(..end); continue; }
            let headers = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
            return Ok(Some(Resp { status, headers }));
        }
    }
}

fn why(what: &str, r: &Resp) -> String {
    match r.status { 413 => "audio demasiado grande para Signal".into(), 429 => "Signal pide esperar (429)".into(), 400 => format!("{what}: peticion rechazada (400)"), s => format!("{what}: HTTP {s}") }
}

/// Location of the resumable upload, as a path on the same CDN host.
fn created(r: &Resp) -> Result<String, String> {
    if !(200..300).contains(&r.status) { return Err(why("crear subida", r)); }
    url_path(r.header("location").ok_or("la CDN no devolvio Location")?)
}

fn uploaded(f: &Form, n: usize, r: &Resp) -> Result<(), String> {
    if r.status == 308 { return Err("subida incompleta (308)".into()); }
    if !(200..300).contains(&r.status) { return Err(why("subir audio", r)); }
    if f.cdn == 3 {
        if let Some(o) = r.header("upload-offset") { if o.parse::<usize>().ok() != Some(n) { return Err("la CDN no guardo todo el audio".into()); } }
    }
    Ok(())
}

/// Pointer for the uploaded blob. `size` is the unpadded plaintext length; `digest` is SHA-256 of the whole encrypted blob.
#[allow(clippy::too_many_arguments)]
pub fn pointer(f: &Form, content_type: &str, key: &[u8], digest: &[u8], size: u32, secs: f32, waveform: Vec<u8>, now_ms: u64, uuid: [u8; 16]) -> AttachmentPointer {
    AttachmentPointer {
        attachment_identifier: Some(AttachmentIdentifier::CdnKey(f.key.clone())),
        client_uuid: Some(uuid.to_vec()),
        content_type: Some(content_type.into()), key: Some(key.to_vec()), size: Some(size), digest: Some(digest.to_vec()),
        flags: Some(1), // VOICE_MESSAGE
        upload_timestamp: Some(now_ms), cdn_number: Some(f.cdn),
        audio_waveform: (!waveform.is_empty()).then_some(waveform), audio_duration_seconds: Some(secs), ..Default::default()
    }
}

enum St { Form, CreateOpen, CreateWait, PutOpen, PutSend(usize), PutWait }
pub enum Up {
    /// Percentage 0..=99 and what is happening, for the status line.
    Working(u32, &'static str),
    Done(Form),
}

/// One encrypted blob on its way to the CDN. Each `step` does at most one blocking thing (a REST request, a TLS
/// connect, one 16 KB write). The CDN socket (TLS slot 1) is shared with downloads: do not open attachments meanwhile.
pub struct UploadJob { blob: Vec<u8>, st: St, form: Option<Form>, loc: String, head: Head, t: Instant }

impl UploadJob {
    pub fn new(blob: Vec<u8>) -> Result<Self, String> {
        if blob.is_empty() || blob.len() > MAX_BLOB { return Err("audio demasiado grande".into()); }
        Ok(UploadJob { blob, st: St::Form, form: None, loc: String::new(), head: Head::default(), t: Instant::now() })
    }
    pub fn blob_len(&self) -> usize { self.blob.len() }

    pub fn step<S: Storage, N: Net>(&mut self, e: &mut Engine<S, N>, budget_ms: u64) -> Result<Up, String> {
        let r = self.step_inner(e, budget_ms);
        if r.is_err() { e.net.dl_close(); }
        r
    }

    fn wait<S: Storage, N: Net>(&mut self, e: &mut Engine<S, N>, budget_ms: u64) -> Result<Option<Resp>, String> {
        let t0 = Instant::now();
        loop {
            match e.net.dl_read(if t0.elapsed().as_millis() == 0 { 5 } else { 0 })? {
                None if self.t.elapsed() > TIMEOUT => return Err("la CDN no responde".into()),
                None => {}
                Some(c) if c.is_empty() => return Err("la CDN cerro la conexion".into()),
                Some(c) => if let Some(r) = self.head.feed(&c)? { e.net.dl_close(); return Ok(Some(r)); },
            }
            if t0.elapsed().as_millis() as u64 >= budget_ms { return Ok(None); }
        }
    }

    fn step_inner<S: Storage, N: Net>(&mut self, e: &mut Engine<S, N>, budget_ms: u64) -> Result<Up, String> {
        let n = self.blob.len();
        match self.st {
            St::Form => {
                let (st, body) = e.rest("GET", &form_path(n), None)?;
                self.form = Some(parse_form(st, &body)?);
                self.st = St::CreateOpen;
                Ok(Up::Working(2, "Conectando con la CDN..."))
            }
            St::CreateOpen => {
                let (host, req) = create_request(self.form.as_ref().ok_or("sin formulario")?)?;
                e.net.dl_open(host, &req)?;
                (self.head, self.t, self.st) = (Head::default(), Instant::now(), St::CreateWait);
                Ok(Up::Working(5, "Preparando subida..."))
            }
            St::CreateWait => match self.wait(e, budget_ms)? {
                None => Ok(Up::Working(5, "Preparando subida...")),
                Some(r) => { self.loc = created(&r)?; self.st = St::PutOpen; Ok(Up::Working(8, "Conectando con la CDN...")) }
            },
            St::PutOpen => {
                let (host, req) = upload_request(self.form.as_ref().ok_or("sin formulario")?, &self.loc, n)?;
                e.net.dl_open(host, &req)?;
                (self.head, self.t, self.st) = (Head::default(), Instant::now(), St::PutSend(0));
                Ok(Up::Working(10, "Subiendo 0%"))
            }
            St::PutSend(sent) => {
                let end = (sent + CHUNK).min(n);
                e.net.dl_write(&self.blob[sent..end])?;
                self.t = Instant::now();
                self.st = if end == n { St::PutWait } else { St::PutSend(end) };
                Ok(Up::Working(10 + (end * 89 / n) as u32, "Subiendo"))
            }
            St::PutWait => match self.wait(e, budget_ms)? {
                None => Ok(Up::Working(99, "Esperando a la CDN...")),
                Some(r) => { let f = self.form.take().ok_or("sin formulario")?; uploaded(&f, n, &r)?; Ok(Up::Done(f)) }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(cdn: u32) -> Form {
        parse_form(200, format!(r#"{{"cdn":{cdn},"key":"abc/DEF_1-2","headers":{{"Host":"x","x-goog-meta":"v","Content-Length":"9"}},"signedUploadLocation":"https://storage.example.org/up/abc?sig=1&b=2"}}"#).as_bytes()).unwrap()
    }
    fn text(b: Vec<u8>) -> String { String::from_utf8(b).unwrap() }

    #[test]
    fn padding_buckets_match_signal() {
        assert_eq!(padded_size(1), 541);
        assert_eq!(padded_size(541), 541);
        assert_eq!(padded_size(542), 568);
        for n in [1000usize, 4096, 123_456, 240_000] { let p = padded_size(n); assert!(p >= n && (p as f64) < n as f64 * 1.0501 + 541.0, "{n} {p}"); }
    }

    #[test]
    fn form_is_validated() {
        let f = form(3);
        assert_eq!((f.cdn, f.key.as_str(), f.loc.as_str()), (3, "abc/DEF_1-2", "/up/abc?sig=1&b=2"));
        assert_eq!(f.headers, vec![("x-goog-meta".to_string(), "v".to_string())], "Host and Content-Length are ours");
        assert_eq!(form_path(1234), "/v4/attachments/form/upload?uploadLength=1234");
        let bad = |j: &str| parse_form(200, j.as_bytes()).is_err();
        assert!(bad(r#"{"cdn":0,"key":"k","headers":{},"signedUploadLocation":"https://h/p"}"#));
        assert!(bad(r#"{"cdn":3,"key":"../k","headers":{},"signedUploadLocation":"https://h/p"}"#));
        assert!(bad(r#"{"cdn":3,"key":"k","headers":{"A":"b\r\nEvil: 1"},"signedUploadLocation":"https://h/p"}"#));
        assert!(bad(r#"{"cdn":3,"key":"k","headers":{"A\r\nB":"b"},"signedUploadLocation":"https://h/p"}"#));
        assert!(bad(r#"{"cdn":3,"key":"k","headers":{},"signedUploadLocation":"http://h/p"}"#));
        assert!(bad(r#"{"cdn":3,"key":"k","headers":{},"signedUploadLocation":"https://h/p q"}"#));
        assert!(parse_form(413, b"").unwrap_err().contains("grande"));
        assert!(parse_form(500, b"").is_err());
    }

    #[test]
    fn requests_per_cdn() {
        let (h, r) = create_request(&form(3)).unwrap();
        let r = text(r);
        assert_eq!(h, "cdn3.signal.org");
        assert!(r.starts_with("POST /up/abc?sig=1&b=2 HTTP/1.1\r\nHost: cdn3.signal.org\r\n") && r.ends_with("\r\n\r\n"));
        for l in ["x-goog-meta: v", "Content-Length: 0", "Upload-Defer-Length: 1", "Tus-Resumable: 1.0.0"] { assert!(r.contains(&format!("{l}\r\n")), "{l}"); }
        assert!(!r.contains("storage.example.org"), "server-chosen host never used");
        let (h, r) = upload_request(&form(3), "/up/abc/r1", 4000).unwrap();
        let r = text(r);
        assert_eq!(h, "cdn3.signal.org");
        assert!(r.starts_with("PATCH /up/abc/r1 HTTP/1.1\r\n"));
        for l in ["Upload-Offset: 0", "Upload-Length: 4000", "Content-Type: application/offset+octet-stream", "Content-Length: 4000", "Tus-Resumable: 1.0.0", "x-goog-meta: v"] { assert!(r.contains(&format!("{l}\r\n")), "{l}"); }
        let (h, r) = create_request(&form(2)).unwrap();
        let r = text(r);
        assert_eq!(h, "cdn2.signal.org");
        assert!(r.contains("Content-Type: application/octet-stream\r\n") && !r.contains("Tus-Resumable"));
        let r = text(upload_request(&form(2), "/up/abc/r1", 4000).unwrap().1);
        assert!(r.starts_with("PUT /up/abc/r1 HTTP/1.1\r\n") && r.contains("Content-Range: bytes 0-3999/4000\r\n") && !r.contains("x-goog-meta"));
    }

    #[test]
    fn responses() {
        let mut h = Head::default();
        assert_eq!(h.feed(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nLocation: https://cdn3.signal.org/up/abc/r1\r\nUpload-Off"), Ok(None));
        let r = h.feed(b"set: 0\r\n\r\n").unwrap().unwrap();
        assert_eq!((r.status, created(&r).unwrap().as_str(), r.header("upload-offset")), (201, "/up/abc/r1", Some("0")));
        assert!(Head::default().feed(&vec![b'x'; 9000]).is_err());
        assert!(Head::default().feed(b"garbage\r\n\r\n").is_err());
        let ok = |s, o: Option<&str>| Resp { status: s, headers: o.map(|o| vec![("upload-offset".to_string(), o.to_string())]).unwrap_or_default() };
        assert!(uploaded(&form(3), 10, &ok(204, Some("10"))).is_ok());
        assert!(uploaded(&form(3), 10, &ok(204, None)).is_ok());
        assert!(uploaded(&form(3), 10, &ok(204, Some("4"))).is_err());
        assert!(uploaded(&form(2), 10, &ok(308, None)).unwrap_err().contains("308"));
        assert!(uploaded(&form(2), 10, &ok(413, None)).unwrap_err().contains("grande"));
        assert!(created(&ok(200, None)).is_err(), "no Location");
    }

    #[test]
    fn pointer_fields() {
        use prost::Message as _;
        let p = pointer(&form(3), "audio/mpeg", &[7; 64], &[9; 32], 1234, 2.5, vec![1, 2, 3], 1_700_000_000_000, [5; 16]);
        let q = AttachmentPointer::decode(&*p.encode_to_vec()).unwrap();
        assert_eq!((attach::kind(&q), attach::dur_ms(&q), q.flags, q.size, q.cdn_number, q.upload_timestamp), (attach::Kind::Voice, 2500, Some(1), Some(1234), Some(3), Some(1_700_000_000_000)));
        assert_eq!(q.attachment_identifier, Some(AttachmentIdentifier::CdnKey("abc/DEF_1-2".into())));
        assert_eq!((q.key.unwrap().len(), q.digest.unwrap().len(), q.client_uuid.unwrap().len()), (64, 32, 16));
        let raw = p.encode_to_vec();
        // uploadTimestamp = field 13 varint (0x68), clientUuid = field 20 bytes (0xa2 0x01)
        for t in [&[0x68][..], &[0xa2, 0x01]] { assert!(raw.windows(t.len()).any(|w| w == t), "{t:x?}"); }
    }
}
