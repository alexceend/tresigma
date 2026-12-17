fn audio() {
    let a = "../tresigma-audio";
    let mut b = cc::Build::new();
    b.compiler("/opt/devkitpro/devkitARM/bin/arm-none-eabi-gcc")
        .archiver("/opt/devkitpro/devkitARM/bin/arm-none-eabi-ar")
        .include(format!("{a}/third_party/faad2/libfaad")).include(format!("{a}/third_party/faad2/include")).include(format!("{a}/third_party/minimp3"))
        .flag("-march=armv6k").flag("-mtune=mpcore").flag("-mfloat-abi=hard").flag("-mtp=soft")
        .define("HAVE_MEMCPY", "1").define("HAVE_STRING_H", "1").define("HAVE_INTTYPES_H", "1")
        .define("HAVE_LRINTF", "1").define("PACKAGE_VERSION", "\"2.x\"")
        .warnings(false).opt_level(2).file(format!("{a}/csrc/glue.c"));
    for e in std::fs::read_dir(format!("{a}/third_party/faad2/libfaad")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "c") { b.file(p); }
    }
    b.compile("audioc");
    println!("cargo:rerun-if-changed={a}/csrc/glue.c");
}

fn main() {
    audio();
    let pl = "/opt/devkitpro/portlibs/3ds";
    cc::Build::new()
        .compiler("/opt/devkitpro/devkitARM/bin/arm-none-eabi-gcc")
        .archiver("/opt/devkitpro/devkitARM/bin/arm-none-eabi-ar")
        .file("src/tls.c")
        .include(format!("{pl}/include"))
        .include("/opt/devkitpro/libctru/include")
        .flag("-march=armv6k").flag("-mtune=mpcore").flag("-mfloat-abi=hard").flag("-mtp=soft")
        .opt_level(2)
        .compile("tlsshim");
    println!("cargo:rustc-link-search=native={pl}/lib");
    for l in ["mbedtls", "mbedx509", "mbedcrypto"] { println!("cargo:rustc-link-lib=static={l}"); }
    println!("cargo:rerun-if-changed=src/tls.c");
}
