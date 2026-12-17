fn main() {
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
