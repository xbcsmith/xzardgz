/// Returns an API client configuration reading the secret from the environment.
pub fn client_config() -> Vec<(String, String)> {
    let api_key = std::env::var("API_KEY").unwrap_or_default();
    vec![("api_key".to_string(), api_key)]
}
