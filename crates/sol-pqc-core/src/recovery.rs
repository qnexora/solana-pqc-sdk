use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::address::SolanaPubkey;
use crate::error::SolPqcError;
use crate::scheme::{PqcPublicKey, PqcScheme, PqcSecretKey, sign, verify};

/// Domain separator for Solana PQC backup-key hash commitments (32 bytes on-chain).
pub const COMMITMENT_DOMAIN: &[u8] = b"QNexora-Solana-PQC-Backup-v1";

/// Domain separator for signed post-quantum recovery authorizations.
pub const RECOVERY_DOMAIN: &[u8] = b"QNexora-Solana-PQC-Recovery-v1";

/// Compact 32-byte on-chain commitment to a pre-registered post-quantum backup key.
///
/// Storing a 32-byte commitment on Solana fits comfortably inside a single
/// 1,232-byte IPv6 MTU transaction regardless of whether the backup key is
/// FN-DSA-512 (897 B), ML-DSA-44 (1,312 B), ML-DSA-65 (1,952 B), or SLH-DSA-128s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcBackupCommitment {
    pub solana_account: SolanaPubkey,
    pub scheme: PqcScheme,
    pub commitment: [u8; 32],
}

impl PqcBackupCommitment {
    /// Compute the deterministic 32-byte SHA-256 commitment binding a Solana account,
    /// scheme tag, and post-quantum public key.
    pub fn derive(solana_account: SolanaPubkey, public_key: &PqcPublicKey) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(COMMITMENT_DOMAIN);
        hasher.update([public_key.scheme.tag_byte()]);
        hasher.update(solana_account.as_bytes());
        hasher.update(&public_key.bytes);
        let digest: [u8; 32] = hasher.finalize().into();

        Self {
            solana_account,
            scheme: public_key.scheme,
            commitment: digest,
        }
    }

    /// Hex-encoded 32-byte commitment string.
    pub fn to_hex(&self) -> String {
        hex::encode(self.commitment)
    }

    /// Verify that `revealed_key` hashes to this exact on-chain commitment.
    pub fn matches(&self, revealed_key: &PqcPublicKey) -> bool {
        if revealed_key.scheme != self.scheme {
            return false;
        }
        let recomputed = Self::derive(self.solana_account, revealed_key);
        recomputed.commitment == self.commitment
    }
}

/// Domain-separated payload signed by a pre-registered PQC backup key to authorize
/// migrating assets from a quantum-exposed Solana account to a fresh destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryAuthorization {
    pub source_account: SolanaPubkey,
    pub destination_account: SolanaPubkey,
    pub slot_or_nonce: u64,
    pub commitment: [u8; 32],
    pub scheme: PqcScheme,
    pub revealed_public_key_hex: String,
    pub signature_hex: String,
}

impl RecoveryAuthorization {
    /// Canonical signing message bytes bound to the Solana recovery domain.
    pub fn signing_message(
        source_account: SolanaPubkey,
        destination_account: SolanaPubkey,
        slot_or_nonce: u64,
        commitment: &[u8; 32],
        scheme: PqcScheme,
    ) -> Vec<u8> {
        let mut msg = Vec::with_capacity(RECOVERY_DOMAIN.len() + 32 + 32 + 8 + 32 + 1);
        msg.extend_from_slice(RECOVERY_DOMAIN);
        msg.push(scheme.tag_byte());
        msg.extend_from_slice(source_account.as_bytes());
        msg.extend_from_slice(destination_account.as_bytes());
        msg.extend_from_slice(&slot_or_nonce.to_le_bytes());
        msg.extend_from_slice(commitment);
        msg
    }

    /// Create and sign a recovery authorization using the pre-registered PQC backup key.
    pub fn create_signed(
        source_account: SolanaPubkey,
        destination_account: SolanaPubkey,
        slot_or_nonce: u64,
        public_key: &PqcPublicKey,
        secret_key: &PqcSecretKey,
    ) -> Result<Self, SolPqcError> {
        if public_key.scheme != secret_key.scheme {
            return Err(SolPqcError::Signing(
                "public key and secret key schemes do not match".into(),
            ));
        }
        let commitment = PqcBackupCommitment::derive(source_account, public_key);
        let msg = Self::signing_message(
            source_account,
            destination_account,
            slot_or_nonce,
            &commitment.commitment,
            public_key.scheme,
        );
        let sig = sign(secret_key, &msg)?;

        Ok(Self {
            source_account,
            destination_account,
            slot_or_nonce,
            commitment: commitment.commitment,
            scheme: public_key.scheme,
            revealed_public_key_hex: hex::encode(&public_key.bytes),
            signature_hex: hex::encode(sig),
        })
    }

    /// Fail-closed verification: checks BOTH that the revealed PQC public key matches
    /// the expected on-chain 32-byte commitment AND that the PQC signature is valid.
    pub fn verify_against_commitment(
        &self,
        expected_on_chain_commitment: &PqcBackupCommitment,
    ) -> Result<bool, SolPqcError> {
        if expected_on_chain_commitment.solana_account != self.source_account
            || expected_on_chain_commitment.scheme != self.scheme
            || expected_on_chain_commitment.commitment != self.commitment
        {
            return Err(SolPqcError::CommitmentMismatch);
        }

        let pk_bytes = hex::decode(&self.revealed_public_key_hex)
            .map_err(|e| SolPqcError::Verification(format!("invalid public key hex: {e}")))?;
        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|e| SolPqcError::Verification(format!("invalid signature hex: {e}")))?;

        let revealed_pk = PqcPublicKey {
            scheme: self.scheme,
            bytes: pk_bytes,
        };
        if !expected_on_chain_commitment.matches(&revealed_pk) {
            return Err(SolPqcError::CommitmentMismatch);
        }

        let msg = Self::signing_message(
            self.source_account,
            self.destination_account,
            self.slot_or_nonce,
            &self.commitment,
            self.scheme,
        );
        verify(&revealed_pk, &msg, &sig_bytes)
    }
}

/// Password-encrypted offline backup vault for PQC recovery secret keys
/// (Argon2id key derivation + AES-256-GCM authenticated encryption).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackupVault {
    pub version: u8,
    pub solana_account: String,
    pub scheme: PqcScheme,
    pub commitment_hex: String,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl EncryptedBackupVault {
    /// Encrypt a PQC backup secret key with a user passphrase.
    pub fn seal(
        commitment: &PqcBackupCommitment,
        secret_key: &PqcSecretKey,
        passphrase: &[u8],
    ) -> Result<Self, SolPqcError> {
        if commitment.scheme != secret_key.scheme {
            return Err(SolPqcError::Keystore(
                "commitment and secret key schemes do not match".into(),
            ));
        }

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let mut derived = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(passphrase, &salt, derived.as_mut())
            .map_err(|e| SolPqcError::Keystore(format!("argon2 derivation failed: {e}")))?;

        let cipher = Aes256Gcm::new_from_slice(derived.as_ref())
            .map_err(|e| SolPqcError::Keystore(format!("cipher init failed: {e}")))?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), secret_key.as_bytes())
            .map_err(|e| SolPqcError::Keystore(format!("encryption failed: {e}")))?;

        Ok(Self {
            version: 1,
            solana_account: commitment.solana_account.to_base58(),
            scheme: commitment.scheme,
            commitment_hex: commitment.to_hex(),
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
        })
    }

    /// Decrypt and recover the PQC secret key.
    pub fn open(&self, passphrase: &[u8]) -> Result<PqcSecretKey, SolPqcError> {
        let salt = hex::decode(&self.salt_hex)
            .map_err(|e| SolPqcError::Keystore(format!("invalid salt hex: {e}")))?;
        let nonce_bytes = hex::decode(&self.nonce_hex)
            .map_err(|e| SolPqcError::Keystore(format!("invalid nonce hex: {e}")))?;
        let ciphertext = hex::decode(&self.ciphertext_hex)
            .map_err(|e| SolPqcError::Keystore(format!("invalid ciphertext hex: {e}")))?;

        if nonce_bytes.len() != 12 {
            return Err(SolPqcError::Keystore("nonce must be 12 bytes".into()));
        }

        let mut derived = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(passphrase, &salt, derived.as_mut())
            .map_err(|e| SolPqcError::Keystore(format!("argon2 derivation failed: {e}")))?;

        let cipher = Aes256Gcm::new_from_slice(derived.as_ref())
            .map_err(|e| SolPqcError::Keystore(format!("cipher init failed: {e}")))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
            .map_err(|_| SolPqcError::Keystore("decryption failed (wrong passphrase)".into()))?;

        Ok(PqcSecretKey::from_bytes(self.scheme, plaintext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::SolanaClassicKeypair;
    use crate::scheme::generate_keypair;

    #[test]
    fn recovery_authorization_full_roundtrip_and_tamper_rejection() {
        let src = SolanaClassicKeypair::generate().pubkey();
        let dst = SolanaClassicKeypair::generate().pubkey();
        let pqc = generate_keypair(PqcScheme::FnDsa512).unwrap();
        let commitment = PqcBackupCommitment::derive(src, &pqc.public_key);

        let auth = RecoveryAuthorization::create_signed(
            src,
            dst,
            345_000_000,
            &pqc.public_key,
            &pqc.secret_key,
        )
        .unwrap();

        assert!(auth.verify_against_commitment(&commitment).unwrap());

        // Changing destination must invalidate the PQC signature.
        let mut tampered_dst = auth.clone();
        tampered_dst.destination_account = SolanaClassicKeypair::generate().pubkey();
        assert!(!tampered_dst.verify_against_commitment(&commitment).unwrap());

        // Substituting another PQC key must fail commitment verification.
        let other_pqc = generate_keypair(PqcScheme::FnDsa512).unwrap();
        let other_commitment = PqcBackupCommitment::derive(src, &other_pqc.public_key);
        assert!(matches!(
            auth.verify_against_commitment(&other_commitment),
            Err(SolPqcError::CommitmentMismatch)
        ));
    }

    #[test]
    fn encrypted_vault_roundtrip_and_wrong_passphrase_rejected() {
        let src = SolanaClassicKeypair::generate().pubkey();
        let pqc = generate_keypair(PqcScheme::MlDsa44).unwrap();
        let commitment = PqcBackupCommitment::derive(src, &pqc.public_key);

        let vault =
            EncryptedBackupVault::seal(&commitment, &pqc.secret_key, b"correct-horse-battery")
                .unwrap();
        let recovered = vault.open(b"correct-horse-battery").unwrap();
        assert_eq!(recovered.as_bytes(), pqc.secret_key.as_bytes());
        assert!(vault.open(b"wrong-passphrase").is_err());
    }
}
