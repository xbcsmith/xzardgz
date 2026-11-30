/// Builds an HTTP client without wire-level logging.
pub fn build_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connection_verbose(false)
        .build()
        .unwrap()
}
