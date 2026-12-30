use std::env;
use std::process::ExitCode;
use std::str::FromStr;

use sol_pqc_core::address::{SolanaClassicKeypair, SolanaPubkey};
use sol_pqc_core::chunk::{ChunkReassembler, RecoveryChunk, encode_recovery_chunks};
use sol_pqc_core::mtu::{
    AVAILABLE_PAYLOAD_BUDGET_BYTES, SOLANA_MAX_TX_BYTES, analyze_all_mtu, run_benchmark,
};
use sol_pqc_core::recovery::{PqcBackupCommitment, RecoveryAuthorization};
use sol_pqc_core::scheme::{PqcPublicKey, PqcScheme, generate_keypair};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "\
sol-pqc-cli — Offline Solana Post-Quantum Backup Key & 1,232-Byte MTU Toolkit

USAGE:
    sol-pqc-cli keygen [--solana-address <BASE58>] [--scheme <fn-dsa-512|ml-dsa-44|ml-dsa-65|slh-dsa-128s>]
    sol-pqc-cli verify-commitment <SOLANA_BASE58> <SCHEME> <PUBKEY_HEX> <COMMITMENT_HEX>
    sol-pqc-cli demo-recovery [--scheme <SCHEME>]
    sol-pqc-cli chunk-demo [--scheme <SCHEME>]
    sol-pqc-cli mtu-report [--json]
    sol-pqc-cli benchmark [--iterations <N>] [--json]
"
    );
}

fn run(args: &[String]) -> Result<(), String> {
    match args[0].as_str() {
        "keygen" => cmd_keygen(&args[1..]),
        "verify-commitment" => cmd_verify_commitment(&args[1..]),
        "demo-recovery" => cmd_demo_recovery(&args[1..]),
        "chunk-demo" => cmd_chunk_demo(&args[1..]),
        "mtu-report" => cmd_mtu_report(&args[1..]),
        "benchmark" => cmd_benchmark(&args[1..]),
        other => Err(format!(
            "unknown subcommand '{other}'. Run --help for usage."
        )),
    }
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let mut sol_addr: Option<String> = None;
    let mut scheme_str = "fn-dsa-512".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--solana-address" => {
                i += 1;
                sol_addr = Some(
                    args.get(i)
                        .ok_or("--solana-address requires a Base58 value")?
                        .clone(),
                );
            }
            "--scheme" => {
                i += 1;
                scheme_str.clone_from(args.get(i).ok_or("--scheme requires a scheme name")?);
            }
            flag => return Err(format!("unexpected argument '{flag}'")),
        }
        i += 1;
    }

    let sol_pk = match sol_addr {
        Some(a) => SolanaPubkey::from_base58(&a).map_err(|e| e.to_string())?,
        None => SolanaClassicKeypair::generate().pubkey(),
    };
    let scheme = PqcScheme::from_str(&scheme_str).map_err(|e| e.to_string())?;
    let kp = generate_keypair(scheme).map_err(|e| e.to_string())?;
    let commitment = PqcBackupCommitment::derive(sol_pk, &kp.public_key);

    println!("Solana Account:         {sol_pk}");
    println!("PQC Scheme:             {} ({})", scheme, scheme.standard());
    println!("On-Chain Commitment:    {} (32 bytes)", commitment.to_hex());
    println!(
        "Public Key Size:        {} bytes",
        kp.public_key.bytes.len()
    );
    println!(
        "Public Key (hex):       {}",
        hex::encode(&kp.public_key.bytes)
    );
    Ok(())
}

fn cmd_verify_commitment(args: &[String]) -> Result<(), String> {
    if args.len() != 4 {
        return Err(
            "usage: sol-pqc-cli verify-commitment <SOLANA_BASE58> <SCHEME> <PUBKEY_HEX> <COMMITMENT_HEX>"
                .into(),
        );
    }
    let sol_pk = SolanaPubkey::from_base58(&args[0]).map_err(|e| e.to_string())?;
    let scheme = PqcScheme::from_str(&args[1]).map_err(|e| e.to_string())?;
    let pk_bytes = hex::decode(&args[2]).map_err(|e| format!("invalid pubkey hex: {e}"))?;
    let expected_bytes =
        hex::decode(&args[3]).map_err(|e| format!("invalid commitment hex: {e}"))?;
    let expected_arr: [u8; 32] = expected_bytes
        .try_into()
        .map_err(|_| "commitment must be exactly 32 bytes (64 hex chars)")?;

    let expected = PqcBackupCommitment {
        solana_account: sol_pk,
        scheme,
        commitment: expected_arr,
    };
    let pk = PqcPublicKey {
        scheme,
        bytes: pk_bytes,
    };

    if expected.matches(&pk) {
        println!("VALID: PQC public key matches the 32-byte on-chain commitment.");
        Ok(())
    } else {
        Err("INVALID: PQC public key does NOT match the expected on-chain commitment.".into())
    }
}

fn cmd_demo_recovery(args: &[String]) -> Result<(), String> {
    let mut scheme_str = "fn-dsa-512".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scheme" => {
                i += 1;
                scheme_str.clone_from(args.get(i).ok_or("--scheme requires a scheme name")?);
            }
            flag => return Err(format!("unexpected argument '{flag}'")),
        }
        i += 1;
    }

    let scheme = PqcScheme::from_str(&scheme_str).map_err(|e| e.to_string())?;
    let src = SolanaClassicKeypair::generate().pubkey();
    let dst = SolanaClassicKeypair::generate().pubkey();
    let pqc = generate_keypair(scheme).map_err(|e| e.to_string())?;
    let commitment = PqcBackupCommitment::derive(src, &pqc.public_key);

    let auth = RecoveryAuthorization::create_signed(
        src,
        dst,
        350_000_001,
        &pqc.public_key,
        &pqc.secret_key,
    )
    .map_err(|e| e.to_string())?;
    let verified = auth
        .verify_against_commitment(&commitment)
        .map_err(|e| e.to_string())?;

    println!("Source Account:       {src}");
    println!("Destination Account:  {dst}");
    println!("PQC Scheme:           {scheme}");
    println!("32B Commitment:       {}", commitment.to_hex());
    println!(
        "Signature Size:       {} bytes",
        auth.signature_hex.len() / 2
    );
    println!(
        "Offline Verification: {}",
        if verified { "PASS" } else { "FAIL" }
    );
    if !verified {
        return Err("recovery verification failed".into());
    }
    Ok(())
}

fn cmd_chunk_demo(args: &[String]) -> Result<(), String> {
    let mut scheme_str = "ml-dsa-44".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scheme" => {
                i += 1;
                scheme_str.clone_from(args.get(i).ok_or("--scheme requires a scheme name")?);
            }
            flag => return Err(format!("unexpected argument '{flag}'")),
        }
        i += 1;
    }

    let scheme = PqcScheme::from_str(&scheme_str).map_err(|e| e.to_string())?;
    let src = SolanaClassicKeypair::generate().pubkey();
    let dst = SolanaClassicKeypair::generate().pubkey();
    let pqc = generate_keypair(scheme).map_err(|e| e.to_string())?;
    let commitment = PqcBackupCommitment::derive(src, &pqc.public_key);
    let auth = RecoveryAuthorization::create_signed(
        src,
        dst,
        350_000_002,
        &pqc.public_key,
        &pqc.secret_key,
    )
    .map_err(|e| e.to_string())?;

    let chunks = encode_recovery_chunks(&auth).map_err(|e| e.to_string())?;
    let mut wire_packets = Vec::with_capacity(chunks.len());
    for c in &chunks {
        wire_packets.push(c.to_wire_bytes().map_err(|e| e.to_string())?);
    }

    // Reassemble in reverse (out-of-order) to demonstrate resilience.
    let mut reassembler = ChunkReassembler::new();
    for raw in wire_packets.iter().rev() {
        let decoded = RecoveryChunk::from_wire_bytes(raw).map_err(|e| e.to_string())?;
        reassembler.push(decoded).map_err(|e| e.to_string())?;
    }
    let restored = reassembler.finalize().map_err(|e| e.to_string())?;
    let verified = restored
        .verify_against_commitment(&commitment)
        .map_err(|e| e.to_string())?;

    let max_wire = wire_packets.iter().map(Vec::len).max().unwrap_or(0);
    println!("PQC Scheme:              {scheme}");
    println!("Solana MTU Payload Cap:  {AVAILABLE_PAYLOAD_BUDGET_BYTES} bytes (1,232 B IPv6 MTU)");
    println!("Chunks Produced:         {}", wire_packets.len());
    println!("Max Chunk Wire Size:     {max_wire} bytes");
    println!(
        "Out-of-Order Reassembly: {}",
        if verified { "PASS" } else { "FAIL" }
    );
    if !verified {
        return Err("chunked recovery verification failed".into());
    }
    Ok(())
}

fn cmd_mtu_report(args: &[String]) -> Result<(), String> {
    let as_json = args.iter().any(|a| a == "--json");
    let rows = analyze_all_mtu();
    if as_json {
        let out = serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }

    println!(
        "Solana IPv6 MTU Limit: {SOLANA_MAX_TX_BYTES} B | Est. Payload Budget: {AVAILABLE_PAYLOAD_BUDGET_BYTES} B\n"
    );
    println!(
        "| Scheme | PK (B) | Sig (B) | 32B Commit Tx (B) | Sig Fits 1 Tx? | PK+Sig (B) | Raw Lower Bound | Encoded Chunks |"
    );
    println!("| :--- | ---: | ---: | ---: | :---: | ---: | ---: | ---: |");
    for r in rows {
        println!(
            "| {} | {} | {} | {} (fits: {}) | {} | {} | {} | {} |",
            r.scheme,
            r.public_key_bytes,
            r.signature_bytes,
            r.pre_registration_tx_bytes,
            if r.pre_registration_fits_single_tx {
                "yes"
            } else {
                "no"
            },
            if r.inline_sig_only_fits_single_tx {
                "yes"
            } else {
                "no"
            },
            r.inline_pk_plus_sig_bytes,
            r.min_chunked_txs_for_pk_plus_sig,
            r.encoded_recovery_chunks,
        );
    }
    println!(
        "\nNote: Raw Lower Bound = ceil((PK + Sig) / 1,012 B); Encoded Chunks = ceil((113 B auth header + PK + Sig) / 970 B) with 42 B per-chunk wire headers."
    );
    Ok(())
}

fn cmd_benchmark(args: &[String]) -> Result<(), String> {
    let mut iterations = 5usize;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--iterations" => {
                i += 1;
                iterations = args
                    .get(i)
                    .ok_or("--iterations requires an integer")?
                    .parse()
                    .map_err(|_| "--iterations must be a positive integer")?;
            }
            "--json" => as_json = true,
            flag => return Err(format!("unexpected argument '{flag}'")),
        }
        i += 1;
    }

    let rows = run_benchmark(iterations).map_err(|e| e.to_string())?;
    if as_json {
        let out = serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }

    println!(
        "| Scheme | Iters | Keygen (ms) | Sign (ms) | Verify (ms) | PK+Sig (B) | Min Chunked Txs |"
    );
    println!("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |");
    for r in rows {
        println!(
            "| {} | {} | {:.3} | {:.3} | {:.3} | {} | {} |",
            r.mtu.scheme,
            r.iterations,
            r.keygen_ms,
            r.sign_ms,
            r.verify_ms,
            r.mtu.inline_pk_plus_sig_bytes,
            r.mtu.min_chunked_txs_for_pk_plus_sig,
        );
    }
    Ok(())
}
