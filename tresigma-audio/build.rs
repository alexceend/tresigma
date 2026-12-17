// Links the locally built libopus (.prefix); AAC/MP3 are pure Rust (tresigma-dec).
fn main() {
    println!("cargo:rustc-link-search=native=.prefix/lib");
    println!("cargo:rustc-link-lib=static=opus");
}
