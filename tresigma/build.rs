fn main() {
    // short git hash of the checkout, for the About screen; offline, "unknown" when there is no git
    let git = std::process::Command::new("git").args(["rev-parse", "--short=8", "HEAD"]).output().ok().filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=TRESIGMA_GIT={git}");
    println!("cargo:rerun-if-changed=../.git/HEAD");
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
