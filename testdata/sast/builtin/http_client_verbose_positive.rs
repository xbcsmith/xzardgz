/// Builds an HTTP client that logs raw connection bytes.
pub fn build_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connection_verbose(true)
        .build()
        .unwrap()
}
