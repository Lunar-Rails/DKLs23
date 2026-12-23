//! DKLs23 Threshold ECDSA — secp521r1 (NIST P-521) instantiation.
//!
//! Experimental. No chain signs on this curve, so the crate has no address
//! scheme: [`public_key_hex`] stands in wherever a protocol asks for one.
//!
//! The signatures are plain ECDSA over P-521. Sign a SHA-512 digest and any
//! ES512 verifier accepts the result.

pub use dkls23_core::*;

use elliptic_curve::sec1::ToSec1Point;

/// Type alias for a DKLs23 party using NIST P-521.
pub type Party = dkls23_core::protocols::Party<p521::NistP521>;

/// Type alias for a DKLs23 public key package using NIST P-521.
pub type PublicKeyPackage = dkls23_core::protocols::PublicKeyPackage<p521::NistP521>;

/// Hex of the compressed SEC1 encoding (67 bytes) of a NIST P-521 public key.
#[must_use]
pub fn public_key_hex(pk: &p521::AffinePoint) -> String {
    hex::encode(pk.to_sec1_point(true).as_bytes())
}

/// [`AddressScheme`](dkls23_core::curve::AddressScheme) that names a key by
/// [`public_key_hex`].
pub struct PublicKeyHex;

impl dkls23_core::curve::AddressScheme<p521::NistP521> for PublicKeyHex {
    fn compute_address(pk: &p521::AffinePoint) -> String {
        public_key_hex(pk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elliptic_curve::CurveArithmetic;
    use group::CurveAffine;

    #[test]
    fn test_public_key_hex_is_compressed_sec1() {
        let generator = <p521::NistP521 as CurveArithmetic>::AffinePoint::generator();
        let encoded = public_key_hex(&generator);

        assert_eq!(encoded.len(), 2 * 67);
        assert!(encoded.starts_with("02") || encoded.starts_with("03"));
        assert_eq!(
            <PublicKeyHex as dkls23_core::curve::AddressScheme<p521::NistP521>>::compute_address(
                &generator
            ),
            encoded
        );
    }
}
