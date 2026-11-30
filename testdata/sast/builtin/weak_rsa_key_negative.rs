use rand::rngs::OsRng;
use rsa::RsaPrivateKey;

/// Generates a compliant 2048-bit RSA key.
pub fn generate_compliant_key() -> RsaPrivateKey {
    let mut rng = OsRng;
    RsaPrivateKey::new(&mut rng, 2048).unwrap()
}
