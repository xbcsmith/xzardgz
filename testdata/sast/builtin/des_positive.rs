use des::Des;
use des::KeyInit;

/// Builds a broken single-DES cipher.
pub fn des_cipher(key: &[u8]) -> Des {
    Des::new(key.into())
}
