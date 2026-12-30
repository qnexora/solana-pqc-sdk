use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::chunk::{encoded_recovery_chunk_count, framed_recovery_payload_bytes};
use crate::error::SolPqcError;
use crate::scheme::{PqcScheme, generate_keypair, sign, verify};

/// Solana's hard per-transaction IPv6 MTU packet limit in bytes.
pub const SOLANA_MAX_TX_BYTES: usize = 1_232;

/// Typical baseline Solana transaction envelope overhead (1 Ed25519 signature 64 B,
/// message header 3 B, recent blockhash 32 B, 2-3 account keys ~96 B, compact-u16
/// framing & program instruction header ~25 B).
pub const TYPICAL_ENVELOPE_OVERHEAD_BYTES: usize = 220;

/// Remaining instruction payload budget inside a single 1,232-byte Solana packet.
pub const AVAILABLE_PAYLOAD_BUDGET_BYTES: usize =
    SOLANA_MAX_TX_BYTES - TYPICAL_ENVELOPE_OVERHEAD_BYTES;

/// Size of a 32-byte SHA-256 on-chain backup commitment instruction payload
/// (1 B discriminator + 1 B scheme tag + 32 B commitment hash).
pub const COMMITMENT_INSTRUCTION_BYTES: usize = 34;

/// Empirical MTU analysis row for a single PQC scheme on Solana.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtuAnalysisRow {
    pub scheme: PqcScheme,
    pub standard: String,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
    pub pre_registration_tx_bytes: usize,
    pub pre_registration_fits_single_tx: bool,
    pub inline_sig_only_fits_single_tx: bool,
    pub inline_pk_plus_sig_bytes: usize,
    pub inline_pk_plus_sig_fits_single_tx: bool,
    /// Theoretical lower bound for raw `PK + Sig` bytes divided by `AVAILABLE_PAYLOAD_BUDGET_BYTES`
    /// (`1,012 B`), excluding authorization metadata and per-chunk headers.
    pub min_chunked_txs_for_pk_plus_sig: usize,
    /// Canonical binary recovery payload size (`113 B` fixed authorization fields + `PK + Sig`).
    pub framed_recovery_payload_bytes: usize,
    /// Exact wire chunk count produced by `chunk::encode_recovery_chunks` after accounting for
    /// the `113 B` binary authorization header and `42 B` per-chunk header (`970 B` data/chunk).
    pub encoded_recovery_chunks: usize,
}

/// Live local latency + MTU benchmark row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkRow {
    pub mtu: MtuAnalysisRow,
    pub iterations: usize,
    pub keygen_ms: f64,
    pub sign_ms: f64,
    pub verify_ms: f64,
}

/// Compute the Solana 1,232-byte MTU analysis for a given scheme.
pub fn analyze_mtu(scheme: PqcScheme) -> MtuAnalysisRow {
    let pk = scheme.public_key_bytes();
    let sig = scheme.signature_bytes();
    let pre_reg = TYPICAL_ENVELOPE_OVERHEAD_BYTES + COMMITMENT_INSTRUCTION_BYTES;
    let combined = pk + sig;
    let min_chunks = combined.div_ceil(AVAILABLE_PAYLOAD_BUDGET_BYTES);
    let framed_bytes = framed_recovery_payload_bytes(scheme);
    let encoded_chunks = encoded_recovery_chunk_count(scheme);

    MtuAnalysisRow {
        scheme,
        standard: scheme.standard().to_string(),
        public_key_bytes: pk,
        signature_bytes: sig,
        pre_registration_tx_bytes: pre_reg,
        pre_registration_fits_single_tx: pre_reg <= SOLANA_MAX_TX_BYTES,
        inline_sig_only_fits_single_tx: sig <= AVAILABLE_PAYLOAD_BUDGET_BYTES,
        inline_pk_plus_sig_bytes: combined,
        inline_pk_plus_sig_fits_single_tx: combined <= AVAILABLE_PAYLOAD_BUDGET_BYTES,
        min_chunked_txs_for_pk_plus_sig: min_chunks,
        framed_recovery_payload_bytes: framed_bytes,
        encoded_recovery_chunks: encoded_chunks,
    }
}

/// Compute the Solana MTU table across all supported schemes.
pub fn analyze_all_mtu() -> Vec<MtuAnalysisRow> {
    PqcScheme::ALL.into_iter().map(analyze_mtu).collect()
}

/// Run a reproducible local keygen / sign / verify benchmark for all schemes.
pub fn run_benchmark(iterations: usize) -> Result<Vec<BenchmarkRow>, SolPqcError> {
    let iters = iterations.max(1);
    let sample_msg = [0x42u8; 105]; // Exact size of a Solana RecoveryAuthorization signing message
    let mut rows = Vec::with_capacity(PqcScheme::ALL.len());

    for scheme in PqcScheme::ALL {
        // SLH-DSA-128s signing is significantly slower than lattice schemes; cap iterations
        // so the benchmark completes cleanly on commodity CPUs while reporting exact counts.
        let scheme_iters = if scheme == PqcScheme::SlhDsaSha2128s {
            iters.min(3)
        } else {
            iters
        };

        let t0 = Instant::now();
        let mut last_kp = generate_keypair(scheme)?;
        for _ in 1..scheme_iters {
            last_kp = generate_keypair(scheme)?;
        }
        let keygen_total = t0.elapsed();

        let t1 = Instant::now();
        let mut last_sig = sign(&last_kp.secret_key, &sample_msg)?;
        for _ in 1..scheme_iters {
            last_sig = sign(&last_kp.secret_key, &sample_msg)?;
        }
        let sign_total = t1.elapsed();

        let t2 = Instant::now();
        for _ in 0..scheme_iters {
            let ok = verify(&last_kp.public_key, &sample_msg, &last_sig)?;
            if !ok {
                return Err(SolPqcError::Verification(
                    "benchmark self-verification failed".into(),
                ));
            }
        }
        let verify_total = t2.elapsed();

        #[allow(clippy::cast_precision_loss)]
        let denom = scheme_iters as f64;
        rows.push(BenchmarkRow {
            mtu: analyze_mtu(scheme),
            iterations: scheme_iters,
            keygen_ms: (keygen_total.as_secs_f64() * 1000.0) / denom,
            sign_ms: (sign_total.as_secs_f64() * 1000.0) / denom,
            verify_ms: (verify_total.as_secs_f64() * 1000.0) / denom,
        });
    }

    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_registration_always_fits_single_solana_tx() {
        for row in analyze_all_mtu() {
            assert!(row.pre_registration_fits_single_tx);
            assert!(row.pre_registration_tx_bytes <= SOLANA_MAX_TX_BYTES);
        }
    }

    #[test]
    fn fn_dsa_512_sig_fits_single_tx_while_ml_dsa_exceeds_mtu() {
        let falcon = analyze_mtu(PqcScheme::FnDsa512);
        assert!(falcon.inline_sig_only_fits_single_tx);
        assert!(!falcon.inline_pk_plus_sig_fits_single_tx);
        assert_eq!(falcon.min_chunked_txs_for_pk_plus_sig, 2);

        let mldsa44 = analyze_mtu(PqcScheme::MlDsa44);
        assert!(!mldsa44.inline_sig_only_fits_single_tx);
        assert!(!mldsa44.inline_pk_plus_sig_fits_single_tx);
        assert!(mldsa44.min_chunked_txs_for_pk_plus_sig >= 4);
    }

    #[test]
    fn mtu_report_distinguishes_raw_lower_bound_from_framed_chunks() {
        let slh = analyze_mtu(PqcScheme::SlhDsaSha2128s);
        // Raw PK (32) + Sig (7856) = 7888 B -> ceil(7888 / 1012) = 8 theoretical raw chunks
        assert_eq!(slh.min_chunked_txs_for_pk_plus_sig, 8);
        // Framed payload = 113 + 7888 = 8001 B -> ceil(8001 / 970) = 9 actual wire chunks
        assert_eq!(slh.framed_recovery_payload_bytes, 8_001);
        assert_eq!(slh.encoded_recovery_chunks, 9);

        // Verify exact match against real chunk encoder for all fast schemes
        let src = crate::address::SolanaClassicKeypair::generate().pubkey();
        let dst = crate::address::SolanaClassicKeypair::generate().pubkey();
        for scheme in [PqcScheme::FnDsa512, PqcScheme::MlDsa44, PqcScheme::MlDsa65] {
            let row = analyze_mtu(scheme);
            let kp = generate_keypair(scheme).unwrap();
            let auth = crate::recovery::RecoveryAuthorization::create_signed(
                src,
                dst,
                42,
                &kp.public_key,
                &kp.secret_key,
            )
            .unwrap();
            let chunks = crate::chunk::encode_recovery_chunks(&auth).unwrap();
            assert_eq!(row.encoded_recovery_chunks, chunks.len());
        }
    }
}
