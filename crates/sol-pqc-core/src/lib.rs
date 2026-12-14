//! Pure-Rust, zero-`unsafe` post-quantum cryptography primitives and backup-key
//! recovery tooling tailored for the Solana ecosystem.
//!
//! Designed around Solana's **1,232-byte IPv6 MTU transaction packet limit** and
//! pre-registered post-quantum backup-key recovery architectures:
//!
//! - [`address`]: Solana 32-byte Ed25519 public key and Base58 address codec.
//! - [`scheme`]: NIST PQC signature schemes (`FN-DSA-512`, `ML-DSA-44`, `ML-DSA-65`,
//!   `SLH-DSA-SHA2-128s`) with zeroized secret keys.
//! - [`recovery`]: 32-byte SHA-256 on-chain backup-key commitments, domain-separated
//!   recovery authorization signing/verification, and Argon2id + AES-256-GCM vaults.
//! - [`mtu`]: Empirical Solana 1,232-byte MTU packet budget analysis and benchmarks.
//! - [`chunk`]: 1,232-byte IPv6 MTU chunked recovery payload encoder & fail-closed reassembler.

pub mod address;
pub mod chunk;
pub mod error;
pub mod mtu;
pub mod recovery;
pub mod scheme;
