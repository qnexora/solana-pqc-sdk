use std::str::FromStr;

use serde::Deserialize;
use sol_pqc_core::address::{SolanaClassicKeypair, SolanaPubkey};
use sol_pqc_core::chunk::{ChunkReassembler, RecoveryChunk, encode_recovery_chunks};
use sol_pqc_core::mtu::AVAILABLE_PAYLOAD_BUDGET_BYTES;
use sol_pqc_core::recovery::{PqcBackupCommitment, RecoveryAuthorization};
use sol_pqc_core::scheme::{PqcPublicKey, PqcScheme, generate_keypair};

#[derive(Debug, Deserialize)]
struct VectorFile {
    spec: String,
    address_vectors: Vec<AddressVector>,
    commitment_vectors: Vec<CommitmentVector>,
    chunk_count_expectations: Vec<ChunkExpectation>,
}

#[derive(Debug, Deserialize)]
struct AddressVector {
    id: String,
    address: String,
    valid_base58_32b: bool,
    expected_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CommitmentVector {
    id: String,
    solana_address: String,
    scheme: String,
    pubkey_hex: String,
    expected_commitment_hex: String,
}

#[derive(Debug, Deserialize)]
struct ChunkExpectation {
    scheme: String,
    expected_chunks: usize,
}

fn load_vectors() -> VectorFile {
    serde_json::from_str(include_str!("vectors/solana_pqc_vectors.json"))
        .expect("valid solana_pqc_vectors.json fixture")
}

#[test]
fn address_vectors_match_spec() {
    let file = load_vectors();
    assert_ne!(file.spec, "");
    for v in &file.address_vectors {
        let parsed = SolanaPubkey::from_base58(&v.address);
        assert_eq!(
            parsed.is_ok(),
            v.valid_base58_32b,
            "address vector '{}' mismatch",
            v.id
        );
        if let Some(ref exp_hex) = v.expected_hex {
            assert_eq!(hex::encode(parsed.unwrap().as_bytes()), *exp_hex);
        }
    }
}

#[test]
fn commitment_domain_separation_and_determinism() {
    let file = load_vectors();
    let mut seen = Vec::new();
    for v in &file.commitment_vectors {
        let sol_pk = SolanaPubkey::from_base58(&v.solana_address).unwrap();
        let scheme = PqcScheme::from_str(&v.scheme).unwrap();
        let pk = PqcPublicKey {
            scheme,
            bytes: hex::decode(&v.pubkey_hex).unwrap(),
        };
        let c1 = PqcBackupCommitment::derive(sol_pk, &pk);
        let c2 = PqcBackupCommitment::derive(sol_pk, &pk);
        assert_eq!(c1, c2, "commitment '{}' must be deterministic", v.id);
        assert!(c1.matches(&pk));
        assert_eq!(
            c1.to_hex(),
            v.expected_commitment_hex,
            "commitment vector '{}' digest mismatch (got {})",
            v.id,
            c1.to_hex()
        );
        seen.push(c1.commitment);
    }
    // Identical raw pubkey bytes under different scheme tags MUST produce distinct commitments.
    assert_ne!(seen[0], seen[1]);
}

#[test]
fn chunking_fits_solana_mtu_and_reassembles_out_of_order() {
    let file = load_vectors();
    let src = SolanaClassicKeypair::generate().pubkey();
    let dst = SolanaClassicKeypair::generate().pubkey();

    for exp in &file.chunk_count_expectations {
        let scheme = PqcScheme::from_str(&exp.scheme).unwrap();
        let kp = generate_keypair(scheme).unwrap();
        let commitment = PqcBackupCommitment::derive(src, &kp.public_key);
        let auth =
            RecoveryAuthorization::create_signed(src, dst, 42, &kp.public_key, &kp.secret_key)
                .unwrap();

        let chunks = encode_recovery_chunks(&auth).unwrap();
        assert_eq!(
            chunks.len(),
            exp.expected_chunks,
            "scheme '{}' chunk count mismatch",
            exp.scheme
        );

        let mut wire_packets = Vec::with_capacity(chunks.len());
        for c in &chunks {
            let wire = c.to_wire_bytes().unwrap();
            assert!(
                wire.len() <= AVAILABLE_PAYLOAD_BUDGET_BYTES,
                "chunk exceeded Solana 1,012 B payload budget: {} B",
                wire.len()
            );
            wire_packets.push(wire);
        }

        // Deliver chunks in reverse order + duplicate an identical chunk (idempotent).
        let mut reassembler = ChunkReassembler::new();
        for raw in wire_packets.iter().rev() {
            reassembler
                .push(RecoveryChunk::from_wire_bytes(raw).unwrap())
                .unwrap();
        }
        reassembler
            .push(RecoveryChunk::from_wire_bytes(&wire_packets[0]).unwrap())
            .unwrap();
        assert!(reassembler.is_complete());

        let restored = reassembler.finalize().unwrap();
        assert_eq!(restored, auth);
        assert!(restored.verify_against_commitment(&commitment).unwrap());
    }
}

#[test]
fn adversarial_chunk_attacks_are_rejected_fail_closed() {
    let src = SolanaClassicKeypair::generate().pubkey();
    let dst = SolanaClassicKeypair::generate().pubkey();
    let kp = generate_keypair(PqcScheme::MlDsa44).unwrap();
    let auth =
        RecoveryAuthorization::create_signed(src, dst, 99, &kp.public_key, &kp.secret_key).unwrap();
    let chunks = encode_recovery_chunks(&auth).unwrap();
    let wire: Vec<Vec<u8>> = chunks.iter().map(|c| c.to_wire_bytes().unwrap()).collect();

    // 1. Oversized wire packet (> 1,012 B) rejected
    let oversized = vec![0x01u8; AVAILABLE_PAYLOAD_BUDGET_BYTES + 1];
    assert!(RecoveryChunk::from_wire_bytes(&oversized).is_err());

    // 2. Missing chunk fails finalize
    let mut missing = ChunkReassembler::new();
    missing
        .push(RecoveryChunk::from_wire_bytes(&wire[0]).unwrap())
        .unwrap();
    assert!(!missing.is_complete());
    assert!(missing.finalize().is_err());

    // 3. Conflicting duplicate chunk rejected
    let mut dup_conflict = ChunkReassembler::new();
    dup_conflict
        .push(RecoveryChunk::from_wire_bytes(&wire[0]).unwrap())
        .unwrap();
    let mut bad_dup = RecoveryChunk::from_wire_bytes(&wire[0]).unwrap();
    bad_dup.data[0] ^= 0xFF;
    assert!(dup_conflict.push(bad_dup).is_err());

    // 4. Mismatched session_id rejected
    let mut bad_sess = ChunkReassembler::new();
    bad_sess
        .push(RecoveryChunk::from_wire_bytes(&wire[0]).unwrap())
        .unwrap();
    let mut foreign = RecoveryChunk::from_wire_bytes(&wire[1]).unwrap();
    foreign.session_id[0] ^= 0x01;
    assert!(bad_sess.push(foreign).is_err());

    // 5. Tampered payload byte fails SHA-256 session_id integrity check at finalize
    let mut tampered = ChunkReassembler::new();
    for (idx, raw) in wire.iter().enumerate() {
        let mut c = RecoveryChunk::from_wire_bytes(raw).unwrap();
        if idx == 1 {
            c.data[0] ^= 0x01;
        }
        tampered.push(c).unwrap();
    }
    assert!(tampered.finalize().is_err());

    // 6. Unsupported chunk version rejected
    let mut bad_ver = wire[0].clone();
    bad_ver[0] = 99;
    assert!(RecoveryChunk::from_wire_bytes(&bad_ver).is_err());
}
