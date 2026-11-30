/// Forces verbose logging for the whole process.
pub fn init_logging() {
    unsafe {
        std::env::set_var("RUST_LOG", "trace");
    }
}
