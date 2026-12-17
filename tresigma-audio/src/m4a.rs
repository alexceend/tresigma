//! Minimal MP4/M4A demuxer for iOS voice notes: first audio track -> AudioSpecificConfig + (offset,size) per AAC frame.
//! Test: CARGO_MANIFEST_DIR=$PWD rustc --test --edition 2021 src/m4a.rs -o /tmp/m4a_test && /tmp/m4a_test

pub struct M4a {
    pub asc: Vec<u8>,
    pub frames: Vec<(usize, usize)>,
}

fn u32be(d: &[u8], o: usize) -> Option<u32> { Some(u32::from_be_bytes(d.get(o..o.checked_add(4)?)?.try_into().ok()?)) }
/// Offset of the `i`-th `w`-byte table entry after `base` header bytes, checked (armv6k usize is 32-bit).
fn at(base: usize, i: usize, w: usize) -> Option<usize> { base.checked_add(i.checked_mul(w)?) }
/// Entry count `n` declared by a table box, rejected unless the `w`-byte entries really fit after `base` bytes of header.
fn count(t: &[u8], n: u32, base: usize, w: usize) -> Option<usize> {
    let n = usize::try_from(n).ok()?;
    (at(base, n, w)? <= t.len()).then_some(n)
}

/// Iterate child boxes of d: (type, payload range).
fn boxes(d: &[u8]) -> Vec<([u8; 4], std::ops::Range<usize>)> {
    let (mut o, mut v) = (0usize, vec![]);
    while o.checked_add(8).is_some_and(|e| e <= d.len()) {
        let rem = (d.len() - o) as u64;
        let mut sz = u32be(d, o).unwrap() as u64;
        let t: [u8; 4] = d[o + 4..o + 8].try_into().unwrap();
        let mut h = 8usize;
        if sz == 1 { // 64-bit size
            let (Some(hi), Some(lo)) = (u32be(d, o + 8), u32be(d, o + 12)) else { break };
            if hi != 0 { break; } sz = lo as u64; h = 16;
        } else if sz == 0 { sz = rem; }
        if sz < h as u64 || sz > rem { break; }
        let sz = sz as usize; // <= rem <= d.len()
        v.push((t, o + h..o + sz)); o += sz;
    }
    v
}
fn find<'a>(d: &'a [u8], t: &[u8; 4]) -> Option<&'a [u8]> {
    boxes(d).into_iter().find(|(k, _)| k == t).map(|(_, r)| &d[r])
}

/// Walk an esds payload for tag 0x05 (DecoderSpecificInfo).
fn esds_asc(e: &[u8]) -> Option<Vec<u8>> {
    let mut o = 4usize; // version/flags
    while o + 2 <= e.len() {
        let tag = e[o]; o += 1;
        let mut len = 0usize;
        for _ in 0..4 { let b = *e.get(o)?; o += 1; len = len << 7 | (b & 0x7f) as usize; if b & 0x80 == 0 { break; } }
        match tag {
            0x03 => o += 3,   // ES_ID(2)+flags(1) (assumes no stream-dependence/URL/OCR flags)
            0x04 => o += 13,  // DecoderConfigDescriptor fixed part
            0x05 => return e.get(o..o.checked_add(len)?).map(|s| s.to_vec()),
            _ => o = o.checked_add(len)?,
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
        let fixed = u32be(stsz, 4)? as usize;
        let n = if fixed != 0 { usize::try_from(u32be(stsz, 8)?).ok()? } else { count(stsz, u32be(stsz, 8)?, 12, 4)? };
        let size = |i: usize| -> Option<usize> { if fixed != 0 { Some(fixed) } else { Some(u32be(stsz, at(12, i, 4)?)? as usize) } };
        let stsc = find(stbl, b"stsc")?; let nsc = count(stsc, u32be(stsc, 4)?, 8, 12)?;
        let mut runs = vec![]; // (first_chunk, samples_per_chunk)
        for i in 0..nsc { runs.push((u32be(stsc, at(8, i, 12)?)? as usize, u32be(stsc, at(12, i, 12)?)? as usize)); }
        let offs: Vec<usize> = if let Some(c) = find(stbl, b"stco") {
            let m = count(c, u32be(c, 4)?, 8, 4)?; (0..m).map(|i| u32be(c, at(8, i, 4)?).map(|v| v as usize)).collect::<Option<_>>()?
        } else {
            let c = find(stbl, b"co64")?; let m = count(c, u32be(c, 4)?, 8, 8)?;
            // high word must be 0: a >4 GiB offset cannot address a file we hold in memory
            (0..m).map(|i| { let o = at(8, i, 8)?; if u32be(c, o)? != 0 { return None; } u32be(c, o + 4).map(|v| v as usize) }).collect::<Option<_>>()?
        };
        // frames of a real file do not share bytes: cap the running sum of sizes (and the count) by the file length, otherwise a fixed-size
        // stsz plus a huge stsc run and many stco entries pointing at the same bytes would push n frames regardless of the file size
        let mut frames = Vec::with_capacity(n.min(d.len())); let (mut s, mut total) = (0usize, 0usize);
        for (ci, &base) in offs.iter().enumerate() {
            let per = runs.iter().rev().find(|(f, _)| *f <= ci + 1)?.1;
            let mut o = base;
            for _ in 0..per { if s >= n { break; } let z = size(s)?; if o.checked_add(z)? > d.len() { return None; } total = total.checked_add(z.max(1))?; if total > d.len() { return None; } frames.push((o, z)); o += z; s += 1; }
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

    fn bx(t: &[u8; 4], p: &[u8]) -> Vec<u8> { [&((p.len() + 8) as u32).to_be_bytes()[..], &t[..], p].concat() }

    #[test]
    fn hostile_headers_do_not_panic_or_allocate() {
        let d = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/ios.m4a")).unwrap();
        // 1) box size near 4 GiB (wraps `o + sz` on 32-bit) and a 64-bit size with the high word set
        for sz in [u32::MAX, u32::MAX - 7, 0x8000_0000] {
            let mut x = d.clone(); x[..4].copy_from_slice(&sz.to_be_bytes()); let _ = super::parse(&x);
        }
        let mut huge = vec![0, 0, 0, 1, b'm', b'o', b'o', b'v', 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]; huge.extend([0; 8]);
        assert!(super::parse(&huge).is_none());
        // 2) boxes() with an inverted/oversized largesize must stop, not return a bad range
        let mut b = vec![0, 0, 0, 1, b'f', b'r', b'e', b'e', 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xf0]; b.extend([0; 4]);
        assert!(super::boxes(&b).is_empty());
        // 3) stsz claiming 4G entries must neither allocate nor read a wrapped table position
        let stsz = bx(b"stsz", &[0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        assert!(super::count(&stsz[8..], 0xffff_ffff, 12, 4).is_none());
        assert_eq!(super::at(12, 0x4000_0000, 4), if usize::BITS == 32 { None } else { Some(12 + (1usize << 32)) }); // wraps to 12 without checked_mul
        assert_eq!(super::at(usize::MAX - 3, 1, 4), None);
        // 4) fixed-size stsz with a giant n: capacity is bounded by the file, and o+z overflow is caught
        let _ = super::parse(&mutate_all(&d));
    }

    #[test]
    fn shared_bytes_layout_is_capped() {
        // fixed-size stsz (n = u32::MAX, size 1), one stsc run of d.len() samples/chunk, 8 stco entries at offset 0:
        // every chunk ends exactly at EOF, so without a running-size cap this pushes 8 * d.len() frames
        let len = 4096u32;
        let mut stsz = vec![0, 0, 0, 0, 0, 0, 0, 1]; stsz.extend(u32::MAX.to_be_bytes());
        let mut stsc = vec![0, 0, 0, 0, 0, 0, 0, 1]; stsc.extend([0, 0, 0, 1]); stsc.extend(len.to_be_bytes()); stsc.extend([0, 0, 0, 1]);
        let mut stco = vec![0, 0, 0, 0, 0, 0, 0, 8]; for _ in 0..8 { stco.extend(0u32.to_be_bytes()); }
        let mut esds = vec![0u8; 4]; esds.extend([0x05, 2, 0x12, 0x10]);
        let mut mp4a = vec![0u8; 28]; mp4a.extend(bx(b"esds", &esds));
        let mut stsd = vec![0, 0, 0, 0, 0, 0, 0, 1]; stsd.extend(bx(b"mp4a", &mp4a));
        let stbl = [bx(b"stsd", &stsd), bx(b"stsz", &stsz), bx(b"stsc", &stsc), bx(b"stco", &stco)].concat();
        let file = [bx(b"moov", &bx(b"trak", &bx(b"mdia", &bx(b"minf", &bx(b"stbl", &stbl))))), vec![0; len as usize - 100]].concat();
        let sizes_ok = file.len() <= len as usize + 400;
        assert!(sizes_ok);
        assert!(super::parse(&file).is_none(), "must reject frames that reuse the same bytes");
        // sanity: the same layout with one chunk of 10 one-byte frames is accepted
        let mut stsc2 = stsc.clone(); stsc2[12..16].copy_from_slice(&10u32.to_be_bytes());
        let mut stco2 = vec![0, 0, 0, 0, 0, 0, 0, 1]; stco2.extend(0u32.to_be_bytes());
        let stbl2 = [bx(b"stsd", &stsd), bx(b"stsz", &stsz), bx(b"stsc", &stsc2), bx(b"stco", &stco2)].concat();
        let ok = [bx(b"moov", &bx(b"trak", &bx(b"mdia", &bx(b"minf", &bx(b"stbl", &stbl2))))), vec![0; 100]].concat();
        assert_eq!(super::parse(&ok).map(|m| m.frames.len()), Some(10));
    }

    fn mutate_all(d: &[u8]) -> Vec<u8> { let mut x = d.to_vec(); for w in x.chunks_mut(97) { w[0] = 0xff; } x }

    #[test]
    fn mutation_fuzz_loop_never_panics() {
        let d = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/ios.m4a")).unwrap();
        let head = &d[..d.len().min(4096)]; // moov of this clip may be at the end; mutate both ends
        let tail = &d[d.len().saturating_sub(4096)..];
        let mut x = 0x9e37_79b9u32;
        let mut rnd = || { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x };
        for _ in 0..3000 {
            let mut m = d.clone();
            for _ in 0..(1 + rnd() % 8) {
                let src = if rnd() & 1 == 0 { head } else { tail }; let base = if std::ptr::eq(src, head) { 0 } else { d.len() - tail.len() };
                let i = base + (rnd() as usize % src.len()); m[i] = match rnd() % 3 { 0 => 0xff, 1 => 0, _ => rnd() as u8 };
            }
            if rnd() % 5 == 0 { m.truncate(rnd() as usize % m.len()); }
            if let Some(p) = super::parse(&m) { assert!(p.frames.iter().all(|&(o, z)| o.checked_add(z).is_some_and(|e| e <= m.len()))); }
        }
    }
}
