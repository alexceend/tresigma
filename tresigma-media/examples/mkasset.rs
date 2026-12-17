//! `cargo run --example mkasset -- in.jpg assets/photo.enc` : encrypts with the demo key/IV and prints the pointer fields.
use tresigma_media::{digest, encrypt};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let plain = std::fs::read(&a[1]).unwrap();
    let key: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect();
    // Signal pads plaintext with zeros to a size bucket; do the same so the `size` truncation is exercised.
    let mut padded = plain.clone();
    padded.resize(plain.len() + 1000, 0);
    let blob = encrypt(&padded, &key, [0x42; 16]);
    std::fs::write(&a[2], &blob).unwrap();
    println!("size={} digest={:?}", plain.len(), digest(&blob));
}
