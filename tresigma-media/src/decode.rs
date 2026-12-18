//! JPEG (DCT-domain 1/2,1/4,1/8 downscale) and PNG (row-streamed) decode to RGB888, then a streaming
//! box filter into the final size. Memory is bounded by the scaled image, never the full-resolution one.
use crate::Error;

/// Max source pixels for sequential JPEG / non-interlaced PNG (time-bound on ARM11, not RAM-bound).
pub const MAX_PIXELS: u32 = 16_000_000;
/// Progressive JPEG keeps all DCT coefficients (6 B/px) and interlaced PNG a full frame (<=4 B/px): ~12 MB max.
pub const MAX_PIXELS_BUFFERED: u32 = 2_000_000;
/// WebP is decoded into one full RGB(A) frame (<= 4 MB at this cap) plus the decoder's own planes.
pub const MAX_PIXELS_WEBP: u32 = 1 << 20;
/// Animated WebP also keeps a canvas and a frame buffer (3 x 4 B/px): stickers are 512x512.
pub const MAX_PIXELS_WEBP_ANIM: u32 = 1 << 18;
const MAX_WEBP_BYTES: usize = 4 << 20;
pub const BG: [u8; 3] = [30, 30, 46]; // default colour alpha is composited over

#[derive(Clone, Copy)]
pub enum Target {
    /// Fit inside w x h keeping aspect, never upscale (chat view: 400x240).
    Fit(u16, u16),
    /// Centre-crop to w x h (thumbnails: 64x64); smaller sources are not upscaled.
    Cover(u16, u16),
}
pub struct Rgb { pub w: u16, pub h: u16, pub data: Vec<u8> }

/// (crop x, y, w, h, dst w, h) for a source of sw x sh.
fn geom(sw: u32, sh: u32, t: Target) -> (u32, u32, u32, u32, u32, u32) {
    match t {
        Target::Fit(tw, th) => {
            let (tw, th) = (tw as u32, th as u32);
            let (dw, dh) = if sw <= tw && sh <= th { (sw, sh) } else if sw * th >= sh * tw {
                (tw, (sh * tw / sw).max(1))
            } else { ((sw * th / sh).max(1), th) };
            (0, 0, sw, sh, dw, dh)
        }
        Target::Cover(tw, th) => {
            let (tw, th) = (tw as u32, th as u32);
            let (cw, ch) = if sw * th > sh * tw { ((sh * tw / th).max(1), sh) } else { (sw, (sw * th / tw).max(1)) };
            (((sw - cw) / 2), (sh - ch) / 2, cw, ch, tw.min(cw), th.min(ch))
        }
    }
}

struct Accum { cx: u32, cy: u32, cw: u32, ch: u32, dw: u32, dh: u32, sum: Vec<u32>, colcnt: Vec<u32>, cur: u32, nrows: u32, out: Vec<u8> }
impl Accum {
    fn new(g: (u32, u32, u32, u32, u32, u32)) -> Self {
        let (cx, cy, cw, ch, dw, dh) = g;
        let mut colcnt = vec![0; dw as usize];
        for x in 0..cw { colcnt[(x * dw / cw) as usize] += 1; }
        Accum { cx, cy, cw, ch, dw, dh, sum: vec![0; dw as usize * 3], colcnt, cur: 0, nrows: 0, out: Vec::with_capacity((dw * dh * 3) as usize) }
    }
    fn flush(&mut self) {
        for i in 0..self.dw as usize {
            let d = self.colcnt[i] * self.nrows;
            for c in 0..3 { self.out.push((self.sum[i * 3 + c] / d) as u8); }
        }
        self.sum.iter_mut().for_each(|s| *s = 0);
        self.nrows = 0;
    }
    /// `row` = full source row, RGB888. Rows must arrive in order.
    fn push(&mut self, y: u32, row: &[u8]) {
        if y < self.cy || y >= self.cy + self.ch { return; }
        let b = (y - self.cy) * self.dh / self.ch;
        if b != self.cur { self.flush(); self.cur = b; }
        for x in 0..self.cw {
            let i = (x * self.dw / self.cw) as usize * 3;
            let p = (self.cx + x) as usize * 3;
            for c in 0..3 { self.sum[i + c] += row[p + c] as u32; }
        }
        self.nrows += 1;
    }
    fn finish(mut self) -> Rgb {
        if self.nrows > 0 { self.flush(); }
        Rgb { w: self.dw as u16, h: self.dh as u16, data: self.out }
    }
}

pub fn decode(data: &[u8], t: Target) -> Result<Rgb, Error> { decode_over(data, t, BG) }

/// Like `decode`, but transparent PNG/WebP pixels are composited over `bg` (stickers: the bubble colour).
pub fn decode_over(data: &[u8], t: Target, bg: [u8; 3]) -> Result<Rgb, Error> {
    match data {
        [0xFF, 0xD8, ..] => jpeg(data, t),
        [0x89, b'P', b'N', b'G', ..] => png(data, t, bg),
        [b'G', b'I', b'F', ..] => Err(Error::Unsupported("gif")),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => webp(data, t, bg),
        _ => Err(Error::Unsupported("unknown image format")),
    }
}

fn jpeg(data: &[u8], t: Target) -> Result<Rgb, Error> {
    use jpeg_decoder::{CodingProcess, PixelFormat};
    let c = |e: jpeg_decoder::Error| Error::Corrupt(e.to_string());
    let mut d = jpeg_decoder::Decoder::new(data);
    d.read_info().map_err(c)?;
    let i = d.info().unwrap();
    let (sw, sh) = (i.width as u32, i.height as u32);
    let cap = if i.coding_process == CodingProcess::DctProgressive { MAX_PIXELS_BUFFERED } else { MAX_PIXELS };
    if sw == 0 || sh == 0 || sw * sh > cap { return Err(Error::TooManyPixels(sw, sh)); }
    let (_, _, cw, ch, dw, dh) = geom(sw, sh, t);
    // Largest DCT scale that still leaves the (cropped) region at least as big as the destination.
    let s = [8u32, 4, 2, 1].into_iter().find(|s| cw / s >= dw && ch / s >= dh).unwrap_or(1);
    let (ow, oh) = d.scale(((sw + s - 1) / s) as u16, ((sh + s - 1) / s) as u16).map_err(c)?;
    let px = d.decode().map_err(c)?;
    let (ow, oh) = (ow as u32, oh as u32);
    let mut a = Accum::new(geom(ow, oh, t));
    let mut row = vec![0u8; ow as usize * 3];
    for y in 0..oh {
        match i.pixel_format {
            PixelFormat::RGB24 => row.copy_from_slice(&px[(y * ow * 3) as usize..((y + 1) * ow * 3) as usize]),
            PixelFormat::L8 => for x in 0..ow as usize { row[x * 3..x * 3 + 3].fill(px[(y * ow) as usize + x]) },
            _ => return Err(Error::Unsupported("jpeg cmyk/16-bit")),
        }
        a.push(y, &row);
    }
    Ok(a.finish())
}

fn png(data: &[u8], t: Target, bg: [u8; 3]) -> Result<Rgb, Error> {
    use png::{ColorType::*, Transformations};
    let c = |e: png::DecodingError| Error::Corrupt(e.to_string());
    let mut dec = png::Decoder::new_with_limits(std::io::Cursor::new(data), png::Limits { bytes: 16 << 20 });
    dec.set_transformations(Transformations::EXPAND | Transformations::STRIP_16);
    let mut r = dec.read_info().map_err(c)?;
    let (sw, sh, il) = { let i = r.info(); (i.width, i.height, i.interlaced) };
    let cap = if il { MAX_PIXELS_BUFFERED } else { MAX_PIXELS };
    if sw == 0 || sh == 0 || (sw as u64 * sh as u64) > cap as u64 { return Err(Error::TooManyPixels(sw, sh)); }
    let (ct, _) = r.output_color_type();
    let mut a = Accum::new(geom(sw, sh, t));
    let mut row = vec![0u8; sw as usize * 3];
    let mut conv = |y: u32, src: &[u8], row: &mut Vec<u8>| -> Result<(), Error> {
        for x in 0..sw as usize {
            let p: [u8; 3] = match ct {
                Grayscale => [src[x]; 3],
                Rgb => [src[x * 3], src[x * 3 + 1], src[x * 3 + 2]],
                GrayscaleAlpha => blend([src[x * 2]; 3], src[x * 2 + 1], bg),
                Rgba => blend([src[x * 4], src[x * 4 + 1], src[x * 4 + 2]], src[x * 4 + 3], bg),
                Indexed => return Err(Error::Unsupported("png indexed")),
            };
            row[x * 3..x * 3 + 3].copy_from_slice(&p);
        }
        a.push(y, row);
        Ok(())
    };
    if il {
        let mut buf = vec![0u8; r.output_buffer_size().ok_or(Error::TooLarge)?];
        let f = r.next_frame(&mut buf).map_err(c)?;
        for y in 0..sh { conv(y, &buf[y as usize * f.line_size..], &mut row)?; }
    } else {
        for y in 0..sh {
            let src = r.next_row().map_err(c)?.ok_or_else(|| Error::Corrupt("png truncated".into()))?;
            conv(y, src.data(), &mut row)?;
        }
    }
    Ok(a.finish())
}

fn blend(p: [u8; 3], a: u8, bg: [u8; 3]) -> [u8; 3] {
    let a = a as u32;
    [0, 1, 2].map(|i| ((p[i] as u32 * a + bg[i] as u32 * (255 - a)) / 255) as u8)
}

/// Lossy (VP8), lossless (VP8L) and alpha, via the pure-Rust `image-webp` (no unsafe). Animated: the first frame.
fn webp(data: &[u8], t: Target, bg: [u8; 3]) -> Result<Rgb, Error> {
    let c = |e: image_webp::DecodingError| Error::Corrupt(e.to_string());
    if data.len() > MAX_WEBP_BYTES { return Err(Error::TooLarge); }
    let mut d = image_webp::WebPDecoder::new(std::io::Cursor::new(data)).map_err(c)?;
    d.set_memory_limit(16 << 20);
    let (sw, sh) = d.dimensions();
    let cap = if d.is_animated() { MAX_PIXELS_WEBP_ANIM } else { MAX_PIXELS_WEBP };
    if sw == 0 || sh == 0 || (sw as u64 * sh as u64) > cap as u64 { return Err(Error::TooManyPixels(sw, sh)); }
    let bpp = if d.has_alpha() { 4 } else { 3 };
    let mut buf = vec![0u8; d.output_buffer_size().ok_or(Error::TooLarge)?];
    d.read_image(&mut buf).map_err(c)?;
    let mut a = Accum::new(geom(sw, sh, t));
    let mut row = vec![0u8; sw as usize * 3];
    for y in 0..sh {
        let src = &buf[(y * sw) as usize * bpp..((y + 1) * sw) as usize * bpp];
        for (o, p) in row.chunks_exact_mut(3).zip(src.chunks_exact(bpp)) {
            o.copy_from_slice(&if bpp == 4 { blend([p[0], p[1], p[2]], p[3], bg) } else { [p[0], p[1], p[2]] });
        }
        a.push(y, &row);
    }
    Ok(a.finish())
}

/// Pixel dimensions from the image's OWN header (sender-supplied width/height are not trusted), without decoding it.
pub fn dimensions(data: &[u8]) -> Result<(u32, u32), Error> {
    let c = |e: String| Error::Corrupt(e);
    match data {
        [0xFF, 0xD8, ..] => { let mut d = jpeg_decoder::Decoder::new(data); d.read_info().map_err(|e| c(e.to_string()))?; let i = d.info().ok_or_else(|| c("no info".into()))?; Ok((i.width as u32, i.height as u32)) }
        [0x89, b'P', b'N', b'G', ..] => { let r = png::Decoder::new(std::io::Cursor::new(data)).read_info().map_err(|e| c(e.to_string()))?; let i = r.info(); Ok((i.width, i.height)) }
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => image_webp::WebPDecoder::new(std::io::Cursor::new(data)).map(|d| d.dimensions()).map_err(|e| c(e.to_string())),
        _ => Err(Error::Unsupported("unknown image format")),
    }
}
