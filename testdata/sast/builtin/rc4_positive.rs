use rc4::Rc4;
use rc4::KeyInit;

/// Builds a broken RC4 stream cipher.
pub fn rc4_cipher(key: &[u8]) -> Rc4<rc4::consts::U16> {
    Rc4::new(key.into())
}
