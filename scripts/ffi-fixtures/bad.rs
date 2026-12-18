// Fixture: reintroduces the historical bug (len: i64 against C long), plus a wrong pointee and a wrong return width.
use std::ffi::c_void;
extern "C" {
    fn g_aac_open_adts(d: *const u8, len: i64, rate: *mut u32, ch: *mut u32) -> *mut c_void;
    fn g_aac_decode(p: *mut c_void, d: *const u8, len: u32, out: *mut i16, cap: i32, used: *mut u64) -> i64;
}
