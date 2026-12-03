fn build_configs() {
    // ruleid: rust-hardcoded-password-field
    let _ = Config {
        user: "admin".to_string(),
        password: "hunter2".to_string(),
    };
    // ruleid: rust-hardcoded-password-field
    let _ = ClientConfig {
        api_key: "sk_test_123456".to_string(),
    };
    // ok: password read from environment at runtime
    let _ = Config {
        user: "admin".to_string(),
        password: std::env::var("APP_PASSWORD").unwrap_or_default(),
    };
}
