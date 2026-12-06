# Contributing to `solana-pqc-sdk`

Contributions, Solana Transaction v1 pre-registration test vectors, wallet bindings, and security reviews are welcome.

## Verification Checklist

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

All code must remain `#![deny(unsafe_code)]`, pure English, and dual-licensed under `MIT OR Apache-2.0`.
