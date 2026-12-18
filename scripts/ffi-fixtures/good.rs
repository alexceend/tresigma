// Fixture: the fixed declarations (core::ffi::c_long) must pass.
use std::ffi::c_void;
extern "C" {
    fn g_aac_open_adts(d: *const u8, len: core::ffi::c_long, rate: *mut u32, ch: *mut u32) -> *mut c_void;
    fn g_aac_decode(p: *mut c_void, d: *const u8, len: u32, out: *mut i16, cap: i32, used: *mut u32) -> i32;
}
