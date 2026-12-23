/// An ECDSA signature.
///
/// `r` and `s` are big-endian and as long as a scalar of the curve that
/// made them: 32 bytes on secp256k1 and P-256, 66 on P-521.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdsaSignature {
    pub r: Vec<u8>,
    pub s: Vec<u8>,
    pub recovery_id: u8,
}

impl EcdsaSignature {
    /// `r || s`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [self.r.as_slice(), &self.s].concat()
    }

    /// `r || s || recovery_id`.
    #[must_use]
    pub fn to_bytes_with_recovery(&self) -> Vec<u8> {
        let mut out = self.to_bytes();
        out.push(self.recovery_id);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ecdsa_signature_to_bytes() {
        let sig = EcdsaSignature {
            r: vec![0xAA; 32],
            s: vec![0xBB; 32],
            recovery_id: 1,
        };

        let bytes = sig.to_bytes();
        assert_eq!(bytes.len(), 64);
        assert_eq!(&bytes[..32], &[0xAA; 32]);
        assert_eq!(&bytes[32..], &[0xBB; 32]);

        let bytes_with_rec = sig.to_bytes_with_recovery();
        assert_eq!(bytes_with_rec.len(), 65);
        assert_eq!(&bytes_with_rec[..32], &[0xAA; 32]);
        assert_eq!(&bytes_with_rec[32..64], &[0xBB; 32]);
        assert_eq!(bytes_with_rec[64], 1);
    }

    #[test]
    fn test_ecdsa_signature_to_bytes_follows_the_scalar_length() {
        let sig = EcdsaSignature {
            r: vec![0xAA; 66],
            s: vec![0xBB; 66],
            recovery_id: 0,
        };

        assert_eq!(sig.to_bytes().len(), 132);
        assert_eq!(&sig.to_bytes()[66..], &[0xBB; 66]);
        assert_eq!(sig.to_bytes_with_recovery().len(), 133);
    }
}
