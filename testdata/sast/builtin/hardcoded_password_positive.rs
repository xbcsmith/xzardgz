pub struct Config {
    pub user: String,
    pub password: String,
}

/// Builds a configuration with an embedded credential.
pub fn default_config() -> Config {
    Config {
        user: "admin".to_string(),
        password: "hunter2".to_string(),
    }
}
