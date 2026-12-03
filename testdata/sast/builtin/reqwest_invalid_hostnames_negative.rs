use reqwest::ClientBuilder;

fn build_tls_client() -> reqwest::Client {
    ClientBuilder::new().use_rustls_tls().build().unwrap()
}

fn build_explicitly_verifying_client() -> reqwest::Client {
    ClientBuilder::new()
        .danger_accept_invalid_hostnames(false)
        .build()
        .unwrap()
}
