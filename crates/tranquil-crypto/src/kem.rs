use p256::{PublicKey, SecretKey};
use rand::rngs::OsRng;

use crate::CryptoError;

pub trait Kem: Sized {
    type PublicKey;

    fn generate() -> Self;
    fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
    fn to_bytes(&self) -> Vec<u8>;
    fn public_key(&self) -> Self::PublicKey;
}

pub struct P256Kem(p256::SecretKey);

impl Kem for P256Kem {
    type PublicKey = PublicKey;

    fn generate() -> Self {
        let secret_key = SecretKey::random(&mut OsRng);

        Self(secret_key)
    }

    fn from_bytes(bytes: &[u8]) -> Result<P256Kem, CryptoError> {
        let secret_key =
            SecretKey::from_slice(bytes).map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        Ok(P256Kem(secret_key))
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    fn public_key(&self) -> Self::PublicKey {
        self.0.public_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_round_trip() {
        let secret_key = P256Kem::generate();
        let bytes = secret_key.to_bytes();
        let second_key = P256Kem::from_bytes(&bytes).unwrap();
        assert_eq!(secret_key.public_key(), second_key.public_key());
    }

    #[test]
    fn kem_rejects_bad_bytes() {
        let zero_bytes: [u8; 32] = [0; 32];
        assert!(P256Kem::from_bytes(&zero_bytes).is_err());

        let not_enough_bytes: [u8; 33] = [1; 33];
        assert!(P256Kem::from_bytes(&not_enough_bytes).is_err());
    }
}
