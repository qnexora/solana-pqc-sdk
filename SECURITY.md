# Security Policy

## Scope

This policy covers `sol-pqc-core`, `sol-pqc-wasm`, and `sol-pqc-cli` in `qnexora/solana-pqc-sdk`.

## Reporting a Vulnerability

Please **do not** open a public issue for cryptographic, commitment-verification, or key-handling vulnerabilities. Use GitHub **Private Vulnerability Reporting** (Security tab -> Report a vulnerability) and include reproduction steps and expected vs. actual behavior.

## Security Invariants

* `#![deny(unsafe_code)]` workspace-wide.
* Secret key types implement `ZeroizeOnDrop` and omit `Debug` and `Clone`.
* `RecoveryAuthorization::verify_against_commitment` is strictly fail-closed on account, scheme, 32-byte commitment hash, and PQC signature.
