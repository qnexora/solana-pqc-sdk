use thiserror::Error;

/// Errors produced by `sol-pqc-core`.
#[derive(Debug, Error)]
pub enum SolPqcError {
    #[error("invalid Solana Base58 address: {0}")]
    InvalidAddress(String),

    #[error("unsupported or unknown PQC scheme: {0}")]
    UnsupportedScheme(String),

    #[error("key generation failed: {0}")]
    KeyGeneration(String),

    #[error("signing failed: {0}")]
    Signing(String),

    #[error("verification failed: {0}")]
    Verification(String),

    #[error("backup commitment mismatch: revealed PQC public key does not match on-chain hash")]
    CommitmentMismatch,

    #[error("keystore encryption/decryption failed: {0}")]
    Keystore(String),

    #[error("MTU chunk encoding/reassembly failed: {0}")]
    Chunking(String),
}
