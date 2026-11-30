use aes_gcm::Aes256Gcm;
use aes_gcm::KeyInit;

/// Builds an AES-256-GCM cipher.
pub fn aes_cipher(key: &[u8]) -> Aes256Gcm {
    Aes256Gcm::new(key.into())
}
