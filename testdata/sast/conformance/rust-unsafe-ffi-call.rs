fn call_foreign(c_str: &std::ffi::CStr) {
    // ruleid: rust-unsafe-ffi-call
    unsafe { puts(c_str.as_ptr()) };
    // ok: safe Rust print call
    println!("safe");
}
