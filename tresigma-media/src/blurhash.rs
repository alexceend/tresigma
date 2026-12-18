//! BlurHash decoder (https://blurha.sh, MIT algorithm; this is an independent implementation). The string comes from the sender
//! (`AttachmentPointer.blurHash`), so it is validated hard: <= 9x9 components, exact length, base83 only.
use crate::decode::Rgb;

const B83: &[u8; 83] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz#$%*+,-.:;=?@[]^_{|}~";
/// 4 + 2 * 9 * 9
pub const MAX_LEN: usize = 166;

fn d83(s: &[u8]) -> Option<u32> { s.iter().try_fold(0u32, |a, c| Some(a * 83 + B83.iter().position(|b| b == c)? as u32)) }
fn lin(v: u32) -> f32 { let v = v as f32 / 255.0; if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) } }
fn srgb(v: f32) -> u8 { let v = v.clamp(0.0, 1.0); (if v <= 0.003_130_8 { v * 12.92 } else { 1.055 * v.powf(1.0 / 2.4) - 0.055 } * 255.0 + 0.5) as u8 }

/// Decode to `w` x `h` (both 1..=255). None for anything malformed.
pub fn decode(hash: &str, w: u16, h: u16) -> Option<Rgb> {
    let b = hash.as_bytes();
    if b.len() < 6 || b.len() > MAX_LEN || w == 0 || h == 0 || w > 255 || h > 255 { return None; }
    let flag = d83(&b[..1])? as usize;
    let (nx, ny) = (flag % 9 + 1, flag / 9 + 1);
    if ny > 9 || b.len() != 4 + 2 * nx * ny { return None; }
    let maxv = (d83(&b[1..2])? + 1) as f32 / 166.0;
    let dc = d83(&b[2..6])?;
    let mut col = vec![[lin(dc >> 16), lin(dc >> 8 & 255), lin(dc & 255)]];
    for i in 1..nx * ny {
        let v = d83(&b[4 + i * 2..6 + i * 2])?;
        let q = |x: u32| { let t = (x as f32 - 9.0) / 9.0; t.abs() * t * maxv };
        col.push([q(v / 361), q(v / 19 % 19), q(v % 19)]);
    }
    let cx: Vec<Vec<f32>> = (0..w as usize).map(|x| (0..nx).map(|i| (std::f32::consts::PI * x as f32 * i as f32 / w as f32).cos()).collect()).collect();
    let cy: Vec<Vec<f32>> = (0..h as usize).map(|y| (0..ny).map(|j| (std::f32::consts::PI * y as f32 * j as f32 / h as f32).cos()).collect()).collect();
    let mut data = Vec::with_capacity(w as usize * h as usize * 3);
    for y in 0..h as usize { for x in 0..w as usize {
        let mut p = [0f32; 3];
        for j in 0..ny { for i in 0..nx { let f = cx[x][i] * cy[y][j]; for c in 0..3 { p[c] += col[j * nx + i][c] * f; } } }
        data.extend(p.map(srgb));
    } }
    Some(Rgb { w, h, data })
}

#[cfg(test)]
mod tests {
    use super::*;
    // Reference output of blurhash-python 1.x: blurhash.decode("LEHV6nWB2yk8pyo0adR*.7kCMdnj", 6, 4), the example hash of the BlurHash README.
    const REF: [u8; 72] = [135, 164, 177, 149, 169, 177, 172, 177, 175, 181, 180, 171, 170, 175, 172, 149, 169, 178, 128, 158, 173, 141, 158, 168, 162, 157, 157, 170, 158, 149, 160, 159, 155, 141, 159, 170, 120, 148, 162, 131, 141, 151, 150, 128, 125, 158, 125, 108, 150, 135, 125, 134, 144, 154, 128, 144, 151, 138, 141, 143, 157, 138, 123, 169, 139, 111, 162, 142, 123, 141, 143, 144];
    #[test]
    fn known_vector_matches_the_reference_implementation() {
        let i = decode("LEHV6nWB2yk8pyo0adR*.7kCMdnj", 6, 4).unwrap();
        assert_eq!((i.w, i.h, i.data.len()), (6, 4, 72));
        let worst = i.data.iter().zip(REF).map(|(a, b)| (*a as i32 - b as i32).abs()).max().unwrap();
        assert!(worst <= 1, "max diff {worst}"); // float rounding only
    }
    #[test]
    fn hostile_strings_are_rejected() {
        let ok = "LEHV6nWB2yk8pyo0adR*.7kCMdnj";
        for bad in ["", "L", &ok[..27], &format!("{ok}0"), "!EHV6nWB2yk8pyo0adR*.7kCMdnj", "é", &"0".repeat(167), &"~".repeat(166), "~~~~~~"] {
            assert!(decode(bad, 8, 8).is_none(), "{bad:?}");
        }
        assert!(decode(ok, 0, 8).is_none() && decode(ok, 8, 256).is_none());
        // 9x9 components, exact length 166: accepted
        let mut big = String::from("~"); // flag 82 -> 9 x 10: rejected (ny > 9)
        big.push_str(&"0".repeat(165));
        assert!(decode(&big, 8, 8).is_none());
        let mut big = String::from("|"); // flag 80 = 9 x 9
        big.push_str(&"0".repeat(165));
        assert!(decode(&big, 8, 8).is_some());
    }
}
