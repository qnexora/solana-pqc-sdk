//! 1,232-byte IPv6 MTU chunked recovery payload encoder and fail-closed reassembler.
//!
//! Because Solana transactions are bounded by a hard 1,232-byte IPv6 MTU packet limit
//! (leaving ~1,012 bytes of usable instruction data after envelope overhead), full
//! post-quantum recovery authorizations (`FN-DSA-512`, `ML-DSA-44/65`, `SLH-DSA-128s`)
//! must be transmitted across multiple deterministic chunks or an account-backed buffer.
//!
//! Each chunk carries a 42-byte header + up to 970 bytes of canonical binary payload
//! (`42 + 970 = 1,012 <= AVAILABLE_PAYLOAD_BUDGET_BYTES`), bound to a 32-byte
//! domain-separated `session_id = SHA-256(CHUNK_SESSION_DOMAIN || commitment || payload)`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::address::SolanaPubkey;
use crate::error::SolPqcError;
use crate::mtu::AVAILABLE_PAYLOAD_BUDGET_BYTES;
use crate::recovery::RecoveryAuthorization;
use crate::scheme::PqcScheme;

/// Wire format version for Solana PQC MTU recovery chunks.
pub const CHUNK_FORMAT_VERSION: u8 = 1;

/// Fixed binary header size per chunk:
/// `version(1) + scheme_tag(1) + session_id(32) + chunk_index(2) + total_chunks(2) + total_len(4)`.
pub const CHUNK_HEADER_BYTES: usize = 42;

/// Maximum raw payload bytes per chunk so `CHUNK_HEADER_BYTES + data.len() <= 1,012 B`.
pub const MAX_CHUNK_DATA_BYTES: usize = AVAILABLE_PAYLOAD_BUDGET_BYTES - CHUNK_HEADER_BYTES;

/// Domain separator for computing the tamper-evident 32-byte chunk session digest.
pub const CHUNK_SESSION_DOMAIN: &[u8] = b"QNexora-Solana-PQC-ChunkSession-v1";

/// Maximum chunks permitted in a single recovery session (caps memory allocation).
pub const MAX_CHUNKS_PER_SESSION: u16 = 32;

/// Fixed binary header size of a serialized [`RecoveryAuthorization`] payload:
/// `scheme_tag(1) + source(32) + destination(32) + slot_or_nonce(8) + commitment(32) + pk_len(4) + sig_len(4)`.
pub const FIXED_BINARY_AUTH_HEADER_LEN: usize = 1 + 32 + 32 + 8 + 32 + 4 + 4;

/// Exact canonical binary payload length (`113 B` fixed fields + public key + signature)
/// for a [`RecoveryAuthorization`] of the given scheme.
#[must_use]
pub fn framed_recovery_payload_bytes(scheme: PqcScheme) -> usize {
    FIXED_BINARY_AUTH_HEADER_LEN + scheme.public_key_bytes() + scheme.signature_bytes()
}

/// Exact number of 1,232-byte MTU chunks produced by [`encode_recovery_chunks`] for the
/// given scheme, accounting for both the `113 B` binary authorization header and the
/// `42 B` per-chunk framing header (`970 B` usable payload per chunk).
#[must_use]
pub fn encoded_recovery_chunk_count(scheme: PqcScheme) -> usize {
    framed_recovery_payload_bytes(scheme).div_ceil(MAX_CHUNK_DATA_BYTES)
}

fn scheme_from_tag(tag: u8) -> Result<PqcScheme, SolPqcError> {
    match tag {
        0x01 => Ok(PqcScheme::FnDsa512),
        0x02 => Ok(PqcScheme::MlDsa44),
        0x03 => Ok(PqcScheme::MlDsa65),
        0x04 => Ok(PqcScheme::SlhDsaSha2128s),
        other => Err(SolPqcError::UnsupportedScheme(format!(
            "unknown scheme tag {other:#04x}"
        ))),
    }
}

/// Serialize a [`RecoveryAuthorization`] into compact canonical binary form
/// (avoiding 2x hex expansion on Solana transactions).
pub fn serialize_recovery_binary(auth: &RecoveryAuthorization) -> Result<Vec<u8>, SolPqcError> {
    let pk = hex::decode(&auth.revealed_public_key_hex)
        .map_err(|e| SolPqcError::Chunking(format!("invalid revealed_public_key_hex: {e}")))?;
    let sig = hex::decode(&auth.signature_hex)
        .map_err(|e| SolPqcError::Chunking(format!("invalid signature_hex: {e}")))?;

    let pk_len = u32::try_from(pk.len())
        .map_err(|_| SolPqcError::Chunking("public key length exceeds u32".into()))?;
    let sig_len = u32::try_from(sig.len())
        .map_err(|_| SolPqcError::Chunking("signature length exceeds u32".into()))?;

    let mut out = Vec::with_capacity(FIXED_BINARY_AUTH_HEADER_LEN + pk.len() + sig.len());
    out.push(auth.scheme.tag_byte());
    out.extend_from_slice(auth.source_account.as_bytes());
    out.extend_from_slice(auth.destination_account.as_bytes());
    out.extend_from_slice(&auth.slot_or_nonce.to_le_bytes());
    out.extend_from_slice(&auth.commitment);
    out.extend_from_slice(&pk_len.to_le_bytes());
    out.extend_from_slice(&pk);
    out.extend_from_slice(&sig_len.to_le_bytes());
    out.extend_from_slice(&sig);
    Ok(out)
}

/// Deserialize compact canonical binary bytes back into a [`RecoveryAuthorization`].
pub fn deserialize_recovery_binary(bytes: &[u8]) -> Result<RecoveryAuthorization, SolPqcError> {
    if bytes.len() < FIXED_BINARY_AUTH_HEADER_LEN {
        return Err(SolPqcError::Chunking(format!(
            "binary recovery payload too short: {} bytes",
            bytes.len()
        )));
    }

    let scheme = scheme_from_tag(bytes[0])?;
    let src: [u8; 32] = bytes[1..33]
        .try_into()
        .map_err(|_| SolPqcError::Chunking("invalid source account slice".into()))?;
    let dst: [u8; 32] = bytes[33..65]
        .try_into()
        .map_err(|_| SolPqcError::Chunking("invalid destination account slice".into()))?;
    let slot_or_nonce = u64::from_le_bytes(
        bytes[65..73]
            .try_into()
            .map_err(|_| SolPqcError::Chunking("invalid slot/nonce slice".into()))?,
    );
    let commitment: [u8; 32] = bytes[73..105]
        .try_into()
        .map_err(|_| SolPqcError::Chunking("invalid commitment slice".into()))?;

    let pk_len = u32::from_le_bytes(
        bytes[105..109]
            .try_into()
            .map_err(|_| SolPqcError::Chunking("invalid pk_len slice".into()))?,
    ) as usize;
    let pk_end = 109usize
        .checked_add(pk_len)
        .ok_or_else(|| SolPqcError::Chunking("pk_len overflow".into()))?;
    let sig_len_end = pk_end
        .checked_add(4)
        .ok_or_else(|| SolPqcError::Chunking("sig_len offset overflow".into()))?;
    if bytes.len() < sig_len_end {
        return Err(SolPqcError::Chunking("truncated public key bytes".into()));
    }
    let pk_bytes = &bytes[109..pk_end];

    let sig_len = u32::from_le_bytes(
        bytes[pk_end..sig_len_end]
            .try_into()
            .map_err(|_| SolPqcError::Chunking("invalid sig_len slice".into()))?,
    ) as usize;
    let total_expected = sig_len_end
        .checked_add(sig_len)
        .ok_or_else(|| SolPqcError::Chunking("sig_len overflow".into()))?;
    if bytes.len() != total_expected {
        return Err(SolPqcError::Chunking(format!(
            "binary payload length mismatch: expected {total_expected}, got {}",
            bytes.len()
        )));
    }
    let sig_bytes = &bytes[sig_len_end..total_expected];

    Ok(RecoveryAuthorization {
        source_account: SolanaPubkey::from_bytes(src),
        destination_account: SolanaPubkey::from_bytes(dst),
        slot_or_nonce,
        commitment,
        scheme,
        revealed_public_key_hex: hex::encode(pk_bytes),
        signature_hex: hex::encode(sig_bytes),
    })
}

/// Compute the 32-byte session digest binding a commitment and full binary payload.
pub fn compute_session_id(commitment: &[u8; 32], binary_payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CHUNK_SESSION_DOMAIN);
    hasher.update(commitment);
    hasher.update(binary_payload);
    hasher.finalize().into()
}

/// Single MTU-bounded recovery instruction chunk (always `<= 1,012 B` serialized).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryChunk {
    pub version: u8,
    pub scheme: PqcScheme,
    pub session_id: [u8; 32],
    pub chunk_index: u16,
    pub total_chunks: u16,
    pub total_payload_len: u32,
    pub data: Vec<u8>,
}

impl RecoveryChunk {
    /// Encode this chunk into canonical wire bytes suitable for a Solana instruction payload.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, SolPqcError> {
        if self.data.is_empty() || self.data.len() > MAX_CHUNK_DATA_BYTES {
            return Err(SolPqcError::Chunking(format!(
                "chunk data length {} out of bounds (1..={MAX_CHUNK_DATA_BYTES})",
                self.data.len()
            )));
        }
        let mut buf = Vec::with_capacity(CHUNK_HEADER_BYTES + self.data.len());
        buf.push(self.version);
        buf.push(self.scheme.tag_byte());
        buf.extend_from_slice(&self.session_id);
        buf.extend_from_slice(&self.chunk_index.to_le_bytes());
        buf.extend_from_slice(&self.total_chunks.to_le_bytes());
        buf.extend_from_slice(&self.total_payload_len.to_le_bytes());
        buf.extend_from_slice(&self.data);
        Ok(buf)
    }

    /// Decode and validate a wire-encoded Solana instruction chunk (strictly bounded by MTU).
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, SolPqcError> {
        if bytes.len() <= CHUNK_HEADER_BYTES {
            return Err(SolPqcError::Chunking(format!(
                "chunk too short: {} bytes (header is {CHUNK_HEADER_BYTES} bytes)",
                bytes.len()
            )));
        }
        if bytes.len() > AVAILABLE_PAYLOAD_BUDGET_BYTES {
            return Err(SolPqcError::Chunking(format!(
                "chunk exceeds Solana single-packet payload budget: {} > {AVAILABLE_PAYLOAD_BUDGET_BYTES} bytes",
                bytes.len()
            )));
        }

        let version = bytes[0];
        if version != CHUNK_FORMAT_VERSION {
            return Err(SolPqcError::Chunking(format!(
                "unsupported chunk format version {version} (expected {CHUNK_FORMAT_VERSION})"
            )));
        }
        let scheme = scheme_from_tag(bytes[1])?;
        let session_id: [u8; 32] = bytes[2..34]
            .try_into()
            .map_err(|_| SolPqcError::Chunking("invalid session_id slice".into()))?;
        let chunk_index = u16::from_le_bytes([bytes[34], bytes[35]]);
        let total_chunks = u16::from_le_bytes([bytes[36], bytes[37]]);
        let total_payload_len = u32::from_le_bytes([bytes[38], bytes[39], bytes[40], bytes[41]]);

        if total_chunks == 0 || total_chunks > MAX_CHUNKS_PER_SESSION {
            return Err(SolPqcError::Chunking(format!(
                "invalid total_chunks {total_chunks} (allowed 1..={MAX_CHUNKS_PER_SESSION})"
            )));
        }
        if chunk_index >= total_chunks {
            return Err(SolPqcError::Chunking(format!(
                "chunk_index {chunk_index} out of range for total_chunks {total_chunks}"
            )));
        }
        if total_payload_len == 0 {
            return Err(SolPqcError::Chunking(
                "total_payload_len cannot be zero".into(),
            ));
        }

        Ok(Self {
            version,
            scheme,
            session_id,
            chunk_index,
            total_chunks,
            total_payload_len,
            data: bytes[CHUNK_HEADER_BYTES..].to_vec(),
        })
    }
}

/// Encode a signed [`RecoveryAuthorization`] into MTU-safe Solana instruction chunks.
pub fn encode_recovery_chunks(
    auth: &RecoveryAuthorization,
) -> Result<Vec<RecoveryChunk>, SolPqcError> {
    let payload = serialize_recovery_binary(auth)?;
    let total_payload_len = u32::try_from(payload.len())
        .map_err(|_| SolPqcError::Chunking("payload length exceeds u32".into()))?;
    let total_chunks_usize = payload.len().div_ceil(MAX_CHUNK_DATA_BYTES);
    let total_chunks = u16::try_from(total_chunks_usize)
        .map_err(|_| SolPqcError::Chunking("chunk count exceeds u16".into()))?;
    if total_chunks == 0 || total_chunks > MAX_CHUNKS_PER_SESSION {
        return Err(SolPqcError::Chunking(format!(
            "chunk count {total_chunks} out of range 1..={MAX_CHUNKS_PER_SESSION}"
        )));
    }

    let session_id = compute_session_id(&auth.commitment, &payload);
    let mut chunks = Vec::with_capacity(total_chunks_usize);
    for (idx, slice) in payload.chunks(MAX_CHUNK_DATA_BYTES).enumerate() {
        let chunk_index =
            u16::try_from(idx).map_err(|_| SolPqcError::Chunking("chunk index overflow".into()))?;
        chunks.push(RecoveryChunk {
            version: CHUNK_FORMAT_VERSION,
            scheme: auth.scheme,
            session_id,
            chunk_index,
            total_chunks,
            total_payload_len,
            data: slice.to_vec(),
        });
    }
    Ok(chunks)
}

/// Fail-closed out-of-order reassembler for chunked Solana PQC recovery payloads.
#[derive(Debug, Default)]
pub struct ChunkReassembler {
    expected_scheme: Option<PqcScheme>,
    expected_session_id: Option<[u8; 32]>,
    expected_total_chunks: Option<u16>,
    expected_total_len: Option<u32>,
    received: BTreeMap<u16, Vec<u8>>,
}

impl ChunkReassembler {
    /// Create a fresh empty reassembler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a decoded chunk (supports out-of-order delivery; rejects conflicting duplicates
    /// or mismatched session metadata).
    pub fn push(&mut self, chunk: RecoveryChunk) -> Result<(), SolPqcError> {
        if chunk.version != CHUNK_FORMAT_VERSION {
            return Err(SolPqcError::Chunking(format!(
                "unsupported chunk version {}",
                chunk.version
            )));
        }
        if chunk.total_chunks == 0 || chunk.total_chunks > MAX_CHUNKS_PER_SESSION {
            return Err(SolPqcError::Chunking(format!(
                "invalid total_chunks {}",
                chunk.total_chunks
            )));
        }
        if chunk.chunk_index >= chunk.total_chunks {
            return Err(SolPqcError::Chunking(format!(
                "chunk_index {} >= total_chunks {}",
                chunk.chunk_index, chunk.total_chunks
            )));
        }
        if chunk.data.is_empty() || chunk.data.len() > MAX_CHUNK_DATA_BYTES {
            return Err(SolPqcError::Chunking(format!(
                "chunk data size {} out of bounds",
                chunk.data.len()
            )));
        }

        if let Some(s) = self.expected_scheme {
            if s != chunk.scheme {
                return Err(SolPqcError::Chunking(
                    "chunk scheme mismatch within session".into(),
                ));
            }
        } else {
            self.expected_scheme = Some(chunk.scheme);
        }

        if let Some(id) = self.expected_session_id {
            if id != chunk.session_id {
                return Err(SolPqcError::Chunking(
                    "chunk session_id mismatch within session".into(),
                ));
            }
        } else {
            self.expected_session_id = Some(chunk.session_id);
        }

        if let Some(total) = self.expected_total_chunks {
            if total != chunk.total_chunks {
                return Err(SolPqcError::Chunking(
                    "chunk total_chunks mismatch within session".into(),
                ));
            }
        } else {
            self.expected_total_chunks = Some(chunk.total_chunks);
        }

        if let Some(len) = self.expected_total_len {
            if len != chunk.total_payload_len {
                return Err(SolPqcError::Chunking(
                    "chunk total_payload_len mismatch within session".into(),
                ));
            }
        } else {
            self.expected_total_len = Some(chunk.total_payload_len);
        }

        if let Some(existing) = self.received.get(&chunk.chunk_index) {
            if existing != &chunk.data {
                return Err(SolPqcError::Chunking(format!(
                    "conflicting duplicate data for chunk index {}",
                    chunk.chunk_index
                )));
            }
            return Ok(());
        }

        self.received.insert(chunk.chunk_index, chunk.data);
        Ok(())
    }

    /// Whether every chunk (`0..total_chunks`) has been received.
    pub fn is_complete(&self) -> bool {
        self.expected_total_chunks
            .is_some_and(|total| self.received.len() == usize::from(total))
    }

    /// Reassemble all chunks, verify exact length and SHA-256 `session_id` integrity,
    /// and decode the [`RecoveryAuthorization`].
    pub fn finalize(&self) -> Result<RecoveryAuthorization, SolPqcError> {
        let total_chunks = self
            .expected_total_chunks
            .ok_or_else(|| SolPqcError::Chunking("no chunks received".into()))?;
        if self.received.len() != usize::from(total_chunks) {
            return Err(SolPqcError::Chunking(format!(
                "incomplete recovery session: received {} of {total_chunks} chunks",
                self.received.len()
            )));
        }

        let expected_len = self.expected_total_len.unwrap_or(0) as usize;
        let mut payload = Vec::with_capacity(expected_len);
        for idx in 0..total_chunks {
            let slice = self
                .received
                .get(&idx)
                .ok_or_else(|| SolPqcError::Chunking(format!("missing chunk index {idx}")))?;
            payload.extend_from_slice(slice);
        }

        if payload.len() != expected_len {
            return Err(SolPqcError::Chunking(format!(
                "reassembled payload length {} does not match header total_payload_len {expected_len}",
                payload.len()
            )));
        }

        let auth = deserialize_recovery_binary(&payload)?;
        let expected_session = self
            .expected_session_id
            .ok_or_else(|| SolPqcError::Chunking("missing session_id".into()))?;
        let recomputed_session = compute_session_id(&auth.commitment, &payload);
        if recomputed_session != expected_session {
            return Err(SolPqcError::Chunking(
                "reassembled payload failed SHA-256 session_id integrity check".into(),
            ));
        }

        Ok(auth)
    }
}
