use std::str::FromStr;

use serde::Serialize;
use sol_pqc_core::address::SolanaPubkey;
use sol_pqc_core::chunk::encode_recovery_chunks;
use sol_pqc_core::mtu::analyze_all_mtu;
use sol_pqc_core::recovery::{PqcBackupCommitment, RecoveryAuthorization};
use sol_pqc_core::scheme::{PqcPublicKey, PqcScheme, PqcSecretKey, generate_keypair};
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct WasmBackupBundle {
    solana_account: String,
    scheme: PqcScheme,
    commitment_hex: String,
    public_key_hex: String,
    secret_key_hex: String,
}

/// Validate a Base58 Solana account address and check whether it lies on the Ed25519 curve.
#[wasm_bindgen]
pub fn validate_solana_address(address: &str) -> bool {
    SolanaPubkey::from_base58(address).is_ok_and(|pk| pk.is_on_ed25519_curve())
}

/// Generate a PQC backup keypair bound to `solana_address` and return JSON containing
/// the 32-byte on-chain SHA-256 commitment and hex-encoded key material.
#[wasm_bindgen]
pub fn generate_pqc_backup_json(
    solana_address: &str,
    scheme_name: &str,
) -> Result<String, JsValue> {
    let sol_pk =
        SolanaPubkey::from_base58(solana_address).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let scheme = PqcScheme::from_str(scheme_name).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let kp = generate_keypair(scheme).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let commitment = PqcBackupCommitment::derive(sol_pk, &kp.public_key);

    let bundle = WasmBackupBundle {
        solana_account: sol_pk.to_base58(),
        scheme,
        commitment_hex: commitment.to_hex(),
        public_key_hex: hex::encode(&kp.public_key.bytes),
        secret_key_hex: hex::encode(kp.secret_key.as_bytes()),
    };

    serde_json::to_string(&bundle).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Sign a domain-separated Solana recovery authorization JSON payload.
#[wasm_bindgen]
pub fn sign_recovery_json(
    source_address: &str,
    destination_address: &str,
    slot_or_nonce: u64,
    scheme_name: &str,
    public_key_hex: &str,
    secret_key_hex: &str,
) -> Result<String, JsValue> {
    let src =
        SolanaPubkey::from_base58(source_address).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let dst = SolanaPubkey::from_base58(destination_address)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let scheme = PqcScheme::from_str(scheme_name).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let pk_bytes =
        hex::decode(public_key_hex).map_err(|e| JsValue::from_str(&format!("pk hex: {e}")))?;
    let sk_bytes =
        hex::decode(secret_key_hex).map_err(|e| JsValue::from_str(&format!("sk hex: {e}")))?;

    let pk = PqcPublicKey {
        scheme,
        bytes: pk_bytes,
    };
    let sk = PqcSecretKey::from_bytes(scheme, sk_bytes);

    let auth = RecoveryAuthorization::create_signed(src, dst, slot_or_nonce, &pk, &sk)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    serde_json::to_string(&auth).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Verify a recovery authorization JSON against an expected 32-byte hex commitment.
#[wasm_bindgen]
pub fn verify_recovery_json(
    authorization_json: &str,
    expected_commitment_hex: &str,
) -> Result<bool, JsValue> {
    let auth: RecoveryAuthorization = serde_json::from_str(authorization_json)
        .map_err(|e| JsValue::from_str(&format!("invalid authorization json: {e}")))?;
    let comm_bytes = hex::decode(expected_commitment_hex)
        .map_err(|e| JsValue::from_str(&format!("invalid commitment hex: {e}")))?;
    let comm_arr: [u8; 32] = comm_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("commitment must be 32 bytes"))?;

    let expected = PqcBackupCommitment {
        solana_account: auth.source_account,
        scheme: auth.scheme,
        commitment: comm_arr,
    };

    auth.verify_against_commitment(&expected)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[derive(Serialize)]
struct WasmChunkSummary {
    chunk_index: u16,
    total_chunks: u16,
    wire_bytes_len: usize,
    wire_hex: String,
}

/// Encode a signed `RecoveryAuthorization` JSON into MTU-bounded (`<= 1,012 B`) Solana
/// instruction wire chunks and return them as a JSON array.
#[wasm_bindgen]
pub fn chunk_recovery_json(authorization_json: &str) -> Result<String, JsValue> {
    let auth: RecoveryAuthorization = serde_json::from_str(authorization_json)
        .map_err(|e| JsValue::from_str(&format!("invalid authorization json: {e}")))?;
    let chunks = encode_recovery_chunks(&auth).map_err(|e| JsValue::from_str(&e.to_string()))?;

    let mut out = Vec::with_capacity(chunks.len());
    for c in chunks {
        let wire = c
            .to_wire_bytes()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        out.push(WasmChunkSummary {
            chunk_index: c.chunk_index,
            total_chunks: c.total_chunks,
            wire_bytes_len: wire.len(),
            wire_hex: hex::encode(wire),
        });
    }
    serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Return the Solana 1,232-byte MTU analysis table as JSON.
#[wasm_bindgen]
pub fn mtu_budget_json() -> String {
    serde_json::to_string(&analyze_all_mtu()).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sol_pqc_core::address::SolanaClassicKeypair;

    #[test]
    fn wasm_address_validation_works() {
        let kp = SolanaClassicKeypair::generate();
        assert!(validate_solana_address(&kp.pubkey().to_base58()));
        assert!(!validate_solana_address("invalid-address-0OIl"));
    }

    #[test]
    fn wasm_mtu_budget_returns_four_schemes() {
        let json = mtu_budget_json();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 4);
    }
}
