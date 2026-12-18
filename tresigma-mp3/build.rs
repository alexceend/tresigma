// Compiles the vendored shine encoder: devkitARM for the 3DS target, the host C compiler for tests.
fn main() {
    let mut b = cc::Build::new();
    let dir = "third_party/shine";
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "c") {
            b.file(&p);
            println!("cargo:rerun-if-changed={}", p.display());
        }
    }
    b.include(dir).opt_level(2).warnings(false);
    if std::env::var("TARGET").is_ok_and(|t| t.contains("nintendo-3ds")) {
        b.compiler("/opt/devkitpro/devkitARM/bin/arm-none-eabi-gcc")
            .archiver("/opt/devkitpro/devkitARM/bin/arm-none-eabi-ar")
            .flag("-march=armv6k")
            .flag("-mtune=mpcore")
            .flag("-mfloat-abi=hard")
            .flag("-mtp=soft")
            // newlib ARM: int32_t is long, shine psy.c mixes it with int (same size, GCC 14 turns the mismatch into an error)
            .flag("-Wno-error=incompatible-pointer-types")
            .opt_level(3);
    }
    b.compile("shine");
}
