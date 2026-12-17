//! Minimal MP4/M4A demuxer for iOS voice notes: first audio track -> AudioSpecificConfig + (offset,size) per AAC frame.
//! Test: rustc --test --edition 2021 src/m4a.rs -o /tmp/m4a_test && /tmp/m4a_test

pub struct M4a {
    pub asc: Vec<u8>,
    pub frames: Vec<(usize, usize)>,
}

fn u32be(d: &[u8], o: usize) -> Option<u32> { Some(u32::from_be_bytes(d.get(o..o + 4)?.try_into().ok()?)) }

/// Iterate child boxes of d: (type, payload range).
fn boxes(d: &[u8]) -> Vec<([u8; 4], std::ops::Range<usize>)> {
    let (mut o, mut v) = (0usize, vec![]);
    while o + 8 <= d.len() {
        let mut sz = u32be(d, o).unwrap() as usize;
        let t: [u8; 4] = d[o + 4..o + 8].try_into().unwrap();
        let mut h = 8;
        if sz == 1 { // 64-bit size
            let hi = u32be(d, o + 8).unwrap_or(0) as usize; let lo = u32be(d, o + 12).unwrap_or(0) as usize;
            if hi != 0 { break; } sz = lo; h = 16;
        } else if sz == 0 { sz = d.len() - o; }
        if sz < h || o + sz > d.len() { break; }
        v.push((t, o + h..o + sz)); o += sz;
    }
    v
}
fn find<'a>(d: &'a [u8], t: &[u8; 4]) -> Option<&'a [u8]> {
    boxes(d).into_iter().find(|(k, _)| k == t).map(|(_, r)| &d[r])
}

/// Walk an esds payload for tag 0x05 (DecoderSpecificInfo).
fn esds_asc(e: &[u8]) -> Option<Vec<u8>> {
    let mut o = 4; // version/flags
    while o + 2 <= e.len() {
        let tag = e[o]; o += 1;
        let mut len = 0usize;
        for _ in 0..4 { let b = *e.get(o)?; o += 1; len = len << 7 | (b & 0x7f) as usize; if b & 0x80 == 0 { break; } }
        match tag {
            0x03 => o += 3,   // ES_ID(2)+flags(1) (assumes no stream-dependence/URL/OCR flags)
            0x04 => o += 13,  // DecoderConfigDescriptor fixed part
            0x05 => return e.get(o..o + len).map(|s| s.to_vec()),
            _ => o += len,
        }
    }
    None
}

pub fn parse(d: &[u8]) -> Option<M4a> {
    let moov = find(d, b"moov")?;
    for (t, r) in boxes(moov) {
        if &t != b"trak" { continue; }
        let mdia = find(&moov[r], b"mdia")?;
        let stbl = find(find(mdia, b"minf")?, b"stbl")?;
        let stsd = find_in_stsd(find(stbl, b"stsd")?)?;
        let asc = match stsd { Some(a) => a, None => continue };
        let stsz = find(stbl, b"stsz")?;
        let fixed = u32be(stsz, 4)? as usize; let n = u32be(stsz, 8)? as usize;
        let size = |i: usize| -> Option<usize> { if fixed != 0 { Some(fixed) } else { Some(u32be(stsz, 12 + 4 * i)? as usize) } };
        let stsc = find(stbl, b"stsc")?; let nsc = u32be(stsc, 4)? as usize;
        let mut runs = vec![]; // (first_chunk, samples_per_chunk)
        for i in 0..nsc { runs.push((u32be(stsc, 8 + 12 * i)? as usize, u32be(stsc, 12 + 12 * i)? as usize)); }
        let offs: Vec<usize> = if let Some(c) = find(stbl, b"stco") {
            let m = u32be(c, 4)? as usize; (0..m).map(|i| u32be(c, 8 + 4 * i).map(|v| v as usize)).collect::<Option<_>>()?
        } else {
            let c = find(stbl, b"co64")?; let m = u32be(c, 4)? as usize;
            (0..m).map(|i| u32be(c, 12 + 8 * i).map(|v| v as usize)).collect::<Option<_>>()?
        };
        let mut frames = Vec::with_capacity(n); let mut s = 0usize;
        for (ci, &base) in offs.iter().enumerate() {
            let per = runs.iter().rev().find(|(f, _)| *f <= ci + 1)?.1;
            let mut o = base;
            for _ in 0..per { if s >= n { break; } let z = size(s)?; if o + z > d.len() { return None; } frames.push((o, z)); o += z; s += 1; }
        }
        return Some(M4a { asc, frames });
    }
    None
}

/// stsd -> first entry; if it is mp4a, return Some(asc). None = not an AAC entry (skip track).
fn find_in_stsd(stsd: &[u8]) -> Option<Option<Vec<u8>>> {
    let ent = stsd.get(8..)?;
    let b = boxes(ent); let (t, r) = b.first()?;
    if t != b"mp4a" { return Some(None); }
    let e = &ent[r.clone()]; // 28 bytes of AudioSampleEntry, then child boxes
    let esds = find(e.get(28..)?, b"esds")?;
    Some(esds_asc(esds))
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_ios_clip() {
        let d = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/ios.m4a")).unwrap();
        let m = super::parse(&d).expect("parse");
        assert!(m.asc.len() >= 2 && m.asc.len() <= 5, "asc {:?}", m.asc);
        assert!(m.frames.len() > 400, "{}", m.frames.len()); // ~10.0 s / 23.2 ms
        assert!(m.frames.iter().all(|&(o, z)| z > 0 && o + z <= d.len()));
    }
}
