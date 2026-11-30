use md5::Digest;
use md5::Md5;

/// Computes an MD5 digest of the given data.
pub fn compute_md5_digest(data: &[u8]) -> Vec<u8> {
    let result = md5::compute(data);
    result.0.to_vec()
}

/// Creates a new MD5 hasher.
pub fn new_md5_hasher() -> Md5 {
    Md5::new()
}
