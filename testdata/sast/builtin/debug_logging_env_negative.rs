/// Sets a conservative log level.
pub fn init_logging() {
    unsafe {
        std::env::set_var("RUST_LOG", "warn");
    }
}
