// Compiles libopus (fixed-point, no asm/RTCD) + src/shim.c with devkitARM for armv6k.
// OPUS_DIR = checkout of github.com/xiph/opus (not vendored; default is the scratch clone).
use std::{env, fs};

fn list(mk: &str, var: &str) -> Vec<String> {
    let txt = fs::read_to_string(mk).unwrap().replace("\\\n", " ");
    let line = txt.lines().find(|l| l.starts_with(&format!("{var} ="))).unwrap_or_else(|| panic!("{var}"));
    line.split('=').nth(1).unwrap().split_whitespace().map(String::from).collect()
}

fn main() {
    let opus = env::var("OPUS_DIR").unwrap_or("/tmp/claude-1000/scratch/calls/opus".into());
    let pl = "/opt/devkitpro/portlibs/3ds";
    let mut b = cc::Build::new();
    b.compiler("/opt/devkitpro/devkitARM/bin/arm-none-eabi-gcc")
        .archiver("/opt/devkitpro/devkitARM/bin/arm-none-eabi-ar")
        .include(format!("{opus}/include")).include(format!("{opus}/celt")).include(format!("{opus}/silk"))
        .include(format!("{opus}/silk/fixed")).include(&opus)
        .include(format!("{pl}/include")).include("/opt/devkitpro/libctru/include")
        .flag("-march=armv6k").flag("-mtune=mpcore").flag("-mfloat-abi=hard").flag("-mtp=soft")
        .define("OPUS_BUILD", None).define("OPUS_ARM_INLINE_ASM", None).define("OPUS_ARM_INLINE_EDSP", None).define("OPUS_ARM_INLINE_MEDIA", None).define("FIXED_POINT", None).define("USE_ALLOCA", None)
        .define("PACKAGE_VERSION", "\"git\"").define("HAVE_LRINTF", None).define("HAVE_LRINT", None)
        .warnings(false).opt_level(2);
    for (mk, vars) in [("celt_sources.mk", &["CELT_SOURCES"][..]), ("silk_sources.mk", &["SILK_SOURCES", "SILK_SOURCES_FIXED"]),
                       ("opus_sources.mk", &["OPUS_SOURCES", "OPUS_SOURCES_FLOAT"])] {
        for v in vars { for f in list(&format!("{opus}/{mk}"), v) { b.file(format!("{opus}/{f}")); } }
    }
    b.file("src/shim.c").compile("callsc");
    println!("cargo:rustc-link-search=native={pl}/lib");
    for l in ["mbedtls", "mbedx509", "mbedcrypto"] { println!("cargo:rustc-link-lib=static={l}"); }
    println!("cargo:rerun-if-changed=src/shim.c");
}
