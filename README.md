# QNexora Solana Post-Quantum SDK (`solana-pqc-sdk`)

[![CI](https://github.com/qnexora/solana-pqc-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/qnexora/solana-pqc-sdk/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Unsafe Code: Denied](https://img.shields.io/badge/unsafe__code-deny-brightgreen.svg)](Cargo.toml)

Pure-Rust (`#![deny(unsafe_code)]`) and WebAssembly (`wasm-bindgen`) open-source toolkit for **Solana post-quantum backup-key pre-registration, recovery authorization, and 1,232-byte IPv6 MTU engineering**.

> **Engineering Honesty Notice:** Solana mainnet does **not** currently execute native post-quantum signature syscalls in production; Solana core teams are targeting **March 31, 2027** for pre-registered post-quantum asset protection (and *Quantumglow* consensus upgrades thereafter). This repository provides an offline, zero-`unsafe` Milestone 0 SDK, commitment format, WASM bindings, and empirical 1,232-byte MTU benchmarks ready for wallet and protocol integration.

---

## Why 1,232-Byte MTU Drives Solana PQC Architecture

Solana transactions are bounded by a **1,232-byte IPv6 MTU packet limit** (~1,012 bytes of usable instruction payload after signatures, header, blockhash, and account keys). Empirical measurements from `sol-pqc-cli mtu-report`:

| PQC Scheme | Standard | Public Key | Signature | 32B On-Chain Commitment Tx | Sig Fits 1 Tx? | Inline PK + Sig | Raw Lower Bound | Encoded Chunks |
| :--- | :--- | ---: | ---: | :---: | :---: | ---: | ---: | ---: |
| `fn-dsa-512` | FIPS 206 draft (Falcon-512) | `897 B` | `666 B` | `254 B` (fits) | **Yes** | `1,563 B` | `2` | `2` |
| `ml-dsa-44` | FIPS 204 (Level 2) | `1,312 B` | `2,420 B` | `254 B` (fits) | No | `3,732 B` | `4` | `4` |
| `ml-dsa-65` | FIPS 204 (Level 3) | `1,952 B` | `3,309 B` | `254 B` (fits) | No | `5,261 B` | `6` | `6` |
| `slh-dsa-sha2-128s` | FIPS 205 (Hash-Based) | `32 B` | `7,856 B` | `254 B` (fits) | No | `7,888 B` | `8` | `9` |

*(Raw Lower Bound = `ceil((PK + Sig) / 1,012 B)` excluding framing; Encoded Chunks = `ceil((113 B binary auth header + PK + Sig) / 970 B)` including the 42 B per-chunk wire header used by `sol-pqc-core::chunk`.)*

**Architectural takeaway:** Pre-registering a **32-byte SHA-256 commitment** (`PqcBackupCommitment`) fits effortlessly inside a single 254-byte Solana transaction for every NIST PQC algorithm, while full-key/signature reveal during emergency recovery requires either compact `FN-DSA-512` (pre-stored public key + 666 B signature) or multi-transaction / account-backed chunked verification for `ML-DSA` and `SLH-DSA`.

---

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `crates/sol-pqc-core` | Solana Base58 / Ed25519 address codec, NIST PQC schemes (`FN-DSA-512`, `ML-DSA-44`, `ML-DSA-65`, `SLH-DSA-SHA2-128s`), 32-byte `PqcBackupCommitment`, domain-separated `RecoveryAuthorization`, Argon2id+AES-256-GCM encrypted backup vault, and 1,232-byte MTU analyzer |
| `crates/sol-pqc-wasm` | `wasm-bindgen` exports (`validate_solana_address`, `generate_pqc_backup_json`, `sign_recovery_json`, `verify_recovery_json`, `chunk_recovery_json`, `mtu_budget_json`) for browser/Node Solana wallets |
| `crates/sol-pqc-cli` | Offline zero-network CLI (`keygen`, `verify-commitment`, `demo-recovery`, `chunk-demo`, `mtu-report`, `benchmark`) |

---

## Quick Start (100% Offline)

```bash
# Run tests and strict clippy lints
cargo test --workspace
cargo clippy --all-targets -- -D warnings

# Inspect Solana 1,232-byte MTU constraints across PQC schemes
cargo run -p sol-pqc-cli -- mtu-report

# Generate a Solana-bound Falcon-512 backup key and 32-byte on-chain commitment
cargo run -p sol-pqc-cli -- keygen --scheme fn-dsa-512

# Run an end-to-end offline recovery signing & commitment verification demo
cargo run -p sol-pqc-cli -- demo-recovery --scheme ml-dsa-44

# Run the 1,232-byte MTU chunking & out-of-order reassembly demo
cargo run -p sol-pqc-cli -- chunk-demo --scheme ml-dsa-44

# Reproduce local keygen / sign / verify latency benchmarks (release mode recommended)
cargo run --release -p sol-pqc-cli -- benchmark --iterations 10
```

## Security & License

* `#![deny(unsafe_code)]` enforced workspace-wide; all PQC secret keys implement `ZeroizeOnDrop` without `Debug` or `Clone`.
* Recovery verification is strictly **fail-closed**: both the 32-byte on-chain SHA-256 commitment match and the PQC signature must succeed.
* See [SECURITY.md](SECURITY.md) for vulnerability reporting.
* Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
