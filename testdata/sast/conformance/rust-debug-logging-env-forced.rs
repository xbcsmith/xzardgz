fn configure_logging() {
    // ruleid: rust-debug-logging-env-forced
    std::env::set_var("RUST_LOG", "trace");
    // ruleid: rust-debug-logging-env-forced
    env::set_var("RUST_LOG", "debug");
    // ok: warn log level does not expose verbose debug output
    std::env::set_var("RUST_LOG", "warn");
}
