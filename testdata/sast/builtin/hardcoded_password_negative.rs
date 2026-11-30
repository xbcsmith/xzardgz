pub struct Config {
    pub user: String,
    pub password: String,
}

/// Builds a configuration reading the credential from the environment.
pub fn config_from_env() -> Config {
    Config {
        user: "admin".to_string(),
        password: std::env::var("APP_PASSWORD").unwrap_or_default(),
    }
}
