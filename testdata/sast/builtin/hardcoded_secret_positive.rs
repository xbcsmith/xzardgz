/// Returns an API client configuration with an embedded secret.
pub fn client_config() -> Vec<(&'static str, &'static str)> {
    let api_key = "sk-live-0123456789abcdef";
    vec![("api_key", api_key)]
}
