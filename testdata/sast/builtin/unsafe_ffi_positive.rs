use std::ffi::CString;
use std::os::raw::c_char;

unsafe extern "C" {
    fn puts(s: *const c_char) -> i32;
}

/// Calls a foreign function without documenting its invariants.
pub fn print_line(text: &str) {
    let c = CString::new(text).unwrap();
    unsafe { puts(c.as_ptr()) };
}
