//! HMAC for OSPF cryptographic authentication (RFC 5709 / RFC 7474).

use super::packet::CryptoAlg;
use hmac::{Hmac, Mac};

/// RFC 5709 3.3: keys longer than the hash length L are first hashed (standard HMAC only
/// hashes keys longer than the block size); shorter keys are zero-padded, as HMAC does anyway.
pub fn hmac(alg: CryptoAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    macro_rules! run {
        ($h:ty) => {{
            let hashed;
            let key = if key.len() > alg.len() {
                hashed = <$h>::digest(key).to_vec();
                &hashed[..]
            } else {
                key
            };
            let mut m = <Hmac<$h>>::new_from_slice(key).expect("HMAC accepts any key length");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }};
    }
    match alg {
        CryptoAlg::HmacSha1 => run!(sha1::Sha1),
        CryptoAlg::HmacSha256 => run!(sha2::Sha256),
        CryptoAlg::HmacSha384 => run!(sha2::Sha384),
        CryptoAlg::HmacSha512 => run!(sha2::Sha512),
        CryptoAlg::Md5 => unreachable!("keyed MD5 is not an HMAC"),
    }
}
