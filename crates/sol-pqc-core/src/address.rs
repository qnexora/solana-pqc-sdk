use std::fmt;

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::SolPqcError;

/// Canonical 32-byte Solana account public key (Ed25519 / Base58).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SolanaPubkey([u8; 32]);

impl SolanaPubkey {
    /// Construct from raw 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parse a Base58-encoded Solana address (must decode to exactly 32 bytes).
    pub fn from_base58(addr: &str) -> Result<Self, SolPqcError> {
        let decoded = bs58::decode(addr)
            .into_vec()
            .map_err(|e| SolPqcError::InvalidAddress(format!("base58 decode error: {e}")))?;
        let arr: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
            SolPqcError::InvalidAddress(format!("expected 32 bytes, got {}", v.len()))
        })?;
        Ok(Self(arr))
    }

    /// Encode as canonical Base58 Solana address string.
    pub fn to_base58(&self) -> String {
        bs58::encode(self.0).into_string()
    }

    /// Return the underlying 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Check whether these 32 bytes represent a valid Ed25519 curve point
    /// (i.e., an off-curve PDA returns `false`, while standard user wallet keys return `true`).
    pub fn is_on_ed25519_curve(&self) -> bool {
        VerifyingKey::from_bytes(&self.0).is_ok()
    }
}

impl fmt::Debug for SolanaPubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SolanaPubkey({})", self.to_base58())
    }
}

impl fmt::Display for SolanaPubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

/// Ephemeral Ed25519 Solana keypair for local testing and classical baseline comparison.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SolanaClassicKeypair {
    secret: [u8; 32],
    #[zeroize(skip)]
    pubkey: SolanaPubkey,
}

impl SolanaClassicKeypair {
    /// Generate a fresh Ed25519 Solana wallet keypair using OS entropy.
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let pubkey = SolanaPubkey(signing.verifying_key().to_bytes());
        Self {
            secret: signing.to_bytes(),
            pubkey,
        }
    }

    /// Return the corresponding Base58-encodable Solana public key.
    pub const fn pubkey(&self) -> SolanaPubkey {
        self.pubkey
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_program_roundtrip() {
        let sys = SolanaPubkey::from_base58("11111111111111111111111111111111").unwrap();
        assert_eq!(sys.as_bytes(), &[0u8; 32]);
        assert_eq!(sys.to_base58(), "11111111111111111111111111111111");
    }

    #[test]
    fn generated_ed25519_keypair_is_valid_on_curve() {
        let kp = SolanaClassicKeypair::generate();
        let pk = kp.pubkey();
        assert!(pk.is_on_ed25519_curve());
        let parsed = SolanaPubkey::from_base58(&pk.to_base58()).unwrap();
        assert_eq!(parsed, pk);
    }

    #[test]
    fn invalid_addresses_are_rejected() {
        assert!(SolanaPubkey::from_base58("not-valid-0OIl").is_err());
        assert!(SolanaPubkey::from_base58("1111").is_err());
    }
}
