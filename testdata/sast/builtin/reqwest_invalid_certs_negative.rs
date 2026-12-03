use reqwest::ClientBuilder;

fn build_secure_client() -> reqwest::Client {
    ClientBuilder::new().build().unwrap()
}

fn build_explicitly_verifying_client() -> reqwest::Client {
    ClientBuilder::new()
        .danger_accept_invalid_certs(false)
        .build()
        .unwrap()
}
