fn main() {
    // short git hash of the checkout, for the About screen; offline, "unknown" when there is no git
    let git = std::process::Command::new("git").args(["rev-parse", "--short=8", "HEAD"]).output().ok().filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=TRESIGMA_GIT={git}");
    println!("cargo:rerun-if-changed=../.git/HEAD");
    let pl = "/opt/devkitpro/portlibs/3ds";
    let wolf = std::env::var_os("CARGO_FEATURE_TLS_WOLFSSL").is_some();
    // build-time test hooks (local server / CA swap / handshake log); see src/tls_test.h. Never set for release builds.
    let test = std::env::var_os("TRESIGMA_TLS_TEST").is_some();
    println!("cargo:rerun-if-env-changed=TRESIGMA_TLS_TEST");
    let mut b = cc::Build::new();
    b.compiler("/opt/devkitpro/devkitARM/bin/arm-none-eabi-gcc")
        .archiver("/opt/devkitpro/devkitARM/bin/arm-none-eabi-ar")
        .include(format!("{pl}/include"))
        .include("/opt/devkitpro/libctru/include")
        .flag("-march=armv6k").flag("-mtune=mpcore").flag("-mfloat-abi=hard").flag("-mtp=soft")
        .opt_level(2);
    if test { b.define("TS_TLS_TEST", None); }
    if wolf {
        // scripts/build_wolfssl.sh builds build/wolfssl/{include,lib} (pinned, SHA-256 verified source)
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("build/wolfssl");
        assert!(root.join("lib/libwolfssl.a").exists(), "run scripts/build_wolfssl.sh first (feature tls-wolfssl)");
        b.file("src/tls_wolf.c").include(root.join("include")).include("wolfssl").define("WOLFSSL_USER_SETTINGS", None).flag("-mword-relocations");
        b.compile("tlsshim");
        println!("cargo:rustc-link-search=native={}", root.join("lib").display());
        println!("cargo:rustc-link-lib=static=wolfssl");
    } else {
        b.file("src/tls.c").compile("tlsshim");
        println!("cargo:rustc-link-search=native={pl}/lib");
        for l in ["mbedtls", "mbedx509", "mbedcrypto"] { println!("cargo:rustc-link-lib=static={l}"); }
    }
    println!("cargo:rerun-if-changed=src/tls.c");
    println!("cargo:rerun-if-changed=src/tls_wolf.c");
    println!("cargo:rerun-if-changed=src/tls_test.h");
    println!("cargo:rerun-if-changed=wolfssl/user_settings.h");
}
