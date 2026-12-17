//! Parsers for untrusted wire data (WebSocket frames, the tiny protobuf subset of the provisioning socket).
//! Pure and host-testable. Every length goes through `wire_len`: a u64 from the network is range-checked
//! BEFORE it becomes a usize, so a 32-bit target cannot truncate `1<<32 | 10` into 10.

/// Largest single WebSocket frame payload accepted.
pub const MAX_FRAME: usize = 1 << 20;
/// Largest reassembled (fragmented) WebSocket message accepted.
pub const MAX_MSG: usize = 2 << 20;

/// u64 length from the wire -> usize, `None` if it exceeds `max` or does not fit in usize.
pub fn wire_len(v: u64, max: usize) -> Option<usize> {
    usize::try_from(v).ok().filter(|&n| n <= max)
}

/// Parse a message into (field, varint value, bytes) triples. Only wire types 0 and 2.
pub fn fields(mut b: &[u8]) -> Option<Vec<(u64, u64, &[u8])>> {
    fn vi(b: &mut &[u8]) -> Option<u64> {
        let (mut v, mut s) = (0u64, 0u32);
        loop {
            let x = *b.first()?;
            *b = &b[1..];
            if s == 63 && x > 1 { return None; } // would overflow u64
            v |= ((x & 0x7f) as u64) << s;
            if x < 0x80 { return Some(v); }
            s += 7;
            if s > 63 { return None; }
        }
    }
    let mut out = vec![];
    while !b.is_empty() {
        let t = vi(&mut b)?;
        match t & 7 {
            0 => out.push((t >> 3, vi(&mut b)?, &[][..])),
            2 => {
                let l = wire_len(vi(&mut b)?, b.len())?;
                out.push((t >> 3, 0, &b[..l]));
                b = &b[l..];
            }
            _ => return None,
        }
    }
    Some(out)
}

#[derive(Debug, PartialEq)]
pub struct Frame { pub op: u8, pub fin: bool, pub payload: Vec<u8>, pub used: usize }

/// Parse one server->client frame from the front of `b`. `Ok(None)` = need more bytes.
pub fn parse_frame(b: &[u8]) -> Result<Option<Frame>, &'static str> {
    if b.len() < 2 { return Ok(None); }
    let (op, fin, masked) = (b[0] & 15, b[0] & 0x80 != 0, b[1] & 0x80 != 0);
    if b[0] & 0x70 != 0 { return Err("reserved bits set"); }
    if matches!(op, 3..=7 | 11..=15) { return Err("reserved opcode"); }
    let (len, mut o) = match b[1] & 0x7f {
        126 => { if b.len() < 4 { return Ok(None); } (u16::from_be_bytes([b[2], b[3]]) as u64, 4) }
        127 => { if b.len() < 10 { return Ok(None); } (u64::from_be_bytes(b[2..10].try_into().unwrap()), 10) }
        n => (n as u64, 2),
    };
    let n = wire_len(len, MAX_FRAME).ok_or("frame too large")?;
    if op >= 8 && (!fin || n > 125) { return Err("bad control frame"); }
    let key = if masked { if b.len() < o + 4 { return Ok(None); } let k = [b[o], b[o + 1], b[o + 2], b[o + 3]]; o += 4; Some(k) } else { None };
    // n <= 1 MiB and o <= 14, so this cannot overflow even on 32-bit
    if b.len() < o + n { return Ok(None); }
    let mut payload = b[o..o + n].to_vec();
    if let Some(k) = key { for (i, x) in payload.iter_mut().enumerate() { *x ^= k[i & 3]; } }
    Ok(Some(Frame { op, fin, payload, used: o + n }))
}

/// Reassembles fragmented data messages (RFC 6455 5.4) with a total cap.
#[derive(Default)]
pub struct Reasm { buf: Vec<u8>, open: bool }
impl Reasm {
    /// Feed a data frame (op 0/1/2). `Ok(Some(msg))` when the final fragment arrives.
    pub fn feed(&mut self, f: Frame) -> Result<Option<Vec<u8>>, &'static str> {
        match (f.op, self.open) {
            (1 | 2, false) | (0, true) => {}
            _ => return Err("unexpected fragment order"),
        }
        if self.buf.len() + f.payload.len() > MAX_MSG { return Err("message too large"); }
        self.buf.extend_from_slice(&f.payload);
        self.open = !f.fin;
        Ok(f.fin.then(|| std::mem::take(&mut self.buf)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_len_is_32bit_safe() {
        // `(1<<32 | 10) as u32 as usize` == 10 on a 32-bit target: the helper must refuse it everywhere.
        assert_eq!(wire_len(1 << 32 | 10, usize::MAX), if usize::BITS == 64 { Some((1u64 << 32 | 10) as usize) } else { None });
        assert_eq!(wire_len(1 << 32 | 10, 1 << 20), None);
        assert_eq!(wire_len(u64::MAX, usize::MAX), if usize::BITS == 64 { Some(usize::MAX) } else { None });
        assert_eq!(wire_len(10, 10), Some(10));
        assert_eq!(wire_len(11, 10), None);
    }

    #[test]
    fn frame_huge_len_rejected() {
        let mut f = vec![0x82, 127]; f.extend((1u64 << 32 | 10).to_be_bytes()); f.extend([0; 16]);
        assert_eq!(parse_frame(&f), Err("frame too large"));
        let mut f = vec![0x82, 127]; f.extend(u64::MAX.to_be_bytes());
        assert_eq!(parse_frame(&f), Err("frame too large"));
        let mut f = vec![0x82, 127]; f.extend(((MAX_FRAME as u64) + 1).to_be_bytes());
        assert_eq!(parse_frame(&f), Err("frame too large"));
    }

    #[test]
    fn frame_basic_and_partial() {
        let f = [0x82, 3, 1, 2, 3, 9];
        assert_eq!(parse_frame(&f), Ok(Some(Frame { op: 2, fin: true, payload: vec![1, 2, 3], used: 5 })));
        assert_eq!(parse_frame(&f[..4]), Ok(None));
        assert_eq!(parse_frame(&[0x82]), Ok(None));
        assert_eq!(parse_frame(&[0x82, 126, 0]), Ok(None));
        let m = [0x81, 0x82, 1, 2, 3, 4, b'a' ^ 1, b'b' ^ 2];
        assert_eq!(parse_frame(&m).unwrap().unwrap().payload, b"ab");
    }

    #[test]
    fn frame_control_and_reserved_rules() {
        assert!(parse_frame(&[0x09, 0]).is_err()); // ping without FIN
        let mut p = vec![0x89, 126, 0, 126]; p.extend([0; 126]);
        assert_eq!(parse_frame(&p), Err("bad control frame")); // ping > 125
        assert!(parse_frame(&[0xc2, 0]).is_err()); // RSV1
        assert!(parse_frame(&[0x83, 0]).is_err()); // reserved opcode
        assert!(parse_frame(&[0x8b, 0]).is_err());
    }

    #[test]
    fn reassembly_cap_and_order() {
        let frag = |op, fin| Frame { op, fin, payload: vec![0; MAX_FRAME], used: 0 };
        let mut r = Reasm::default();
        assert_eq!(r.feed(frag(2, false)), Ok(None));
        assert_eq!(r.feed(frag(0, false)), Ok(None));
        assert_eq!(r.feed(frag(0, false)), Err("message too large")); // 3 MiB > 2 MiB
        let mut r = Reasm::default();
        assert!(r.feed(frag(0, true)).is_err()); // continuation with nothing open
        r.feed(Frame { op: 1, fin: false, payload: vec![1], used: 0 }).unwrap();
        assert!(r.feed(frag(2, true)).is_err()); // new message mid-fragmentation
        let mut r = Reasm::default();
        r.feed(Frame { op: 1, fin: false, payload: vec![1], used: 0 }).unwrap();
        assert_eq!(r.feed(Frame { op: 0, fin: true, payload: vec![2], used: 0 }), Ok(Some(vec![1, 2])));
    }

    #[test]
    fn protobuf_lengths() {
        // field 1, len-delimited, declared length 1<<32 | 5 (truncates to 5 on a 32-bit usize)
        let mut b = vec![0x0a, 0x85, 0x80, 0x80, 0x80, 0x10]; b.extend([0; 8]);
        assert_eq!(fields(&b), None);
        assert_eq!(fields(&[0x0a, 5, 1, 2]), None); // longer than remaining
        assert_eq!(fields(&[0x0a, 2, 1, 2, 0x10, 7]), Some(vec![(1, 0, &[1u8, 2][..]), (2, 7, &[][..])]));
        assert_eq!(fields(&[0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]), None); // varint overflow
        assert_eq!(fields(&[0x08, 0x80]), None); // truncated
        assert_eq!(fields(&[0x0d, 1, 2, 3, 4]), None); // fixed32 unsupported
        assert_eq!(fields(&[0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).unwrap()[0].1, u64::MAX);
    }

    #[test]
    fn mutation_smoke() { // no panics on arbitrary bytes
        let mut x = 0x1234_5678u32;
        for _ in 0..20000 {
            let n = (x % 40) as usize;
            let v: Vec<u8> = (0..n).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
            let _ = fields(&v); let _ = parse_frame(&v);
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        }
    }
}
