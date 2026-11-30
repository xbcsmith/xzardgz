use chacha20::ChaCha20;
use chacha20::cipher::KeyIvInit;

/// Builds a ChaCha20 stream cipher.
pub fn chacha_cipher(key: &[u8; 32], nonce: &[u8; 12]) -> ChaCha20 {
    ChaCha20::new(key.into(), nonce.into())
}
