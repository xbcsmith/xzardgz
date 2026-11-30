use rand::rngs::OsRng;
use rsa::RsaPrivateKey;

/// Generates a deliberately weak 1024-bit RSA key.
pub fn generate_weak_key() -> RsaPrivateKey {
    let mut rng = OsRng;
    RsaPrivateKey::new(&mut rng, 1024).unwrap()
}
