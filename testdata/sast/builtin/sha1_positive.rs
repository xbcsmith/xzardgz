use sha1::Digest;
use sha1::Sha1;

/// Creates a new SHA-1 hasher using the qualified path.
pub fn new_sha1_hasher() -> Sha1 {
    sha1::Sha1::new()
}

/// Creates a new SHA-1 hasher using the imported name.
pub fn new_sha1_direct() -> Sha1 {
    Sha1::new()
}
