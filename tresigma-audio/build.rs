// Compiles faad2 (AAC), minimp3 and the C glue with devkitARM; links the locally built libopus (.prefix).
fn main() {
    let mut b = cc::Build::new();
    b.compiler("/opt/devkitpro/devkitARM/bin/arm-none-eabi-gcc")
        .archiver("/opt/devkitpro/devkitARM/bin/arm-none-eabi-ar")
        .include("third_party/faad2/libfaad").include("third_party/faad2/include")
        .include("third_party/minimp3").include(".prefix/include")
        .flag("-march=armv6k").flag("-mtune=mpcore").flag("-mfloat-abi=hard").flag("-mtp=soft")
        .define("HAVE_MEMCPY", "1").define("HAVE_STRING_H", "1").define("HAVE_INTTYPES_H", "1")
        .define("HAVE_LRINTF", "1").define("PACKAGE_VERSION", "\"2.x\"")
        .warnings(false).opt_level(2).file("csrc/glue.c");
    for e in std::fs::read_dir("third_party/faad2/libfaad").unwrap() {
        let p = e.unwrap().path();
        if p.extension().map_or(false, |x| x == "c") { b.file(p); }
    }
    b.compile("audioc");
    println!("cargo:rustc-link-search=native=.prefix/lib");
    println!("cargo:rustc-link-lib=static=opus");
    println!("cargo:rerun-if-changed=csrc/glue.c");
}
