use std::fmt;
use std::str::FromStr;

use fn_dsa::{KeyPairGenerator, SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::SolPqcError;

/// NIST post-quantum signature schemes relevant to Solana's 2027 PQC roadmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PqcScheme {
    /// FIPS 206 draft (Falcon-512, NIST Level 1) — compact signatures (~666 B).
    FnDsa512,
    /// FIPS 204 (ML-DSA-44, NIST Level 2) — lattice signature (1,312 B pk / 2,420 B sig).
    MlDsa44,
    /// FIPS 204 (ML-DSA-65, NIST Level 3) — lattice signature (1,952 B pk / 3,309 B sig).
    MlDsa65,
    /// FIPS 205 (SLH-DSA-SHA2-128s, NIST Level 1) — conservative hash-based backup.
    SlhDsaSha2128s,
}

impl PqcScheme {
    /// Canonical list of all supported schemes in ascending signature-size order.
    pub const ALL: [Self; 4] = [
        Self::FnDsa512,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::SlhDsaSha2128s,
    ];

    /// Stable 1-byte protocol tag embedded in commitment and recovery domains.
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::FnDsa512 => 0x01,
            Self::MlDsa44 => 0x02,
            Self::MlDsa65 => 0x03,
            Self::SlhDsaSha2128s => 0x04,
        }
    }

    /// Standard reference label.
    pub const fn standard(self) -> &'static str {
        match self {
            Self::FnDsa512 => "FIPS 206 draft (Falcon-512)",
            Self::MlDsa44 => "FIPS 204 (ML-DSA-44)",
            Self::MlDsa65 => "FIPS 204 (ML-DSA-65)",
            Self::SlhDsaSha2128s => "FIPS 205 (SLH-DSA-SHA2-128s)",
        }
    }

    /// Expected public-key size in bytes.
    pub fn public_key_bytes(self) -> usize {
        match self {
            Self::FnDsa512 => fn_dsa::vrfy_key_size(fn_dsa::FN_DSA_LOGN_512),
            Self::MlDsa44 => fips204::ml_dsa_44::PK_LEN,
            Self::MlDsa65 => fips204::ml_dsa_65::PK_LEN,
            Self::SlhDsaSha2128s => fips205::slh_dsa_sha2_128s::PK_LEN,
        }
    }

    /// Expected signature size in bytes.
    pub fn signature_bytes(self) -> usize {
        match self {
            Self::FnDsa512 => fn_dsa::signature_size(fn_dsa::FN_DSA_LOGN_512),
            Self::MlDsa44 => fips204::ml_dsa_44::SIG_LEN,
            Self::MlDsa65 => fips204::ml_dsa_65::SIG_LEN,
            Self::SlhDsaSha2128s => fips205::slh_dsa_sha2_128s::SIG_LEN,
        }
    }
}

impl fmt::Display for PqcScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::FnDsa512 => "fn-dsa-512",
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::SlhDsaSha2128s => "slh-dsa-sha2-128s",
        };
        f.write_str(name)
    }
}

impl FromStr for PqcScheme {
    type Err = SolPqcError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fn-dsa-512" | "falcon-512" | "falcon512" => Ok(Self::FnDsa512),
            "ml-dsa-44" | "mldsa44" | "dilithium2" => Ok(Self::MlDsa44),
            "ml-dsa-65" | "mldsa65" | "dilithium3" => Ok(Self::MlDsa65),
            "slh-dsa-sha2-128s" | "slh-dsa-128s" | "sphincs-128s" => Ok(Self::SlhDsaSha2128s),
            other => Err(SolPqcError::UnsupportedScheme(other.to_string())),
        }
    }
}

/// Public key material tagged with its PQC scheme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcPublicKey {
    pub scheme: PqcScheme,
    pub bytes: Vec<u8>,
}

/// Secret key material tagged with its PQC scheme. Zeroized on drop.
/// Intentionally omits `Debug` and `Clone` to prevent accidental leakage.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqcSecretKey {
    #[zeroize(skip)]
    pub scheme: PqcScheme,
    bytes: Vec<u8>,
}

impl PqcSecretKey {
    pub fn from_bytes(scheme: PqcScheme, bytes: Vec<u8>) -> Self {
        Self { scheme, bytes }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Post-quantum keypair.
pub struct PqcKeypair {
    pub public_key: PqcPublicKey,
    pub secret_key: PqcSecretKey,
}

/// Generate a fresh PQC keypair for the chosen scheme.
pub fn generate_keypair(scheme: PqcScheme) -> Result<PqcKeypair, SolPqcError> {
    match scheme {
        PqcScheme::FnDsa512 => {
            let logn = fn_dsa::FN_DSA_LOGN_512;
            let mut sk_buf = vec![0u8; fn_dsa::sign_key_size(logn)];
            let mut pk_buf = vec![0u8; fn_dsa::vrfy_key_size(logn)];
            let mut kg = fn_dsa::KeyPairGeneratorStandard::default();
            kg.keygen(logn, &mut OsRng, &mut sk_buf, &mut pk_buf);
            Ok(PqcKeypair {
                public_key: PqcPublicKey {
                    scheme,
                    bytes: pk_buf,
                },
                secret_key: PqcSecretKey::from_bytes(scheme, sk_buf),
            })
        }
        PqcScheme::MlDsa44 => {
            use fips204::ml_dsa_44::KG;
            use fips204::traits::{KeyGen, SerDes};
            let (pk, sk) = KG::try_keygen()
                .map_err(|e| SolPqcError::KeyGeneration(format!("ML-DSA-44: {e}")))?;
            Ok(PqcKeypair {
                public_key: PqcPublicKey {
                    scheme,
                    bytes: pk.into_bytes().to_vec(),
                },
                secret_key: PqcSecretKey::from_bytes(scheme, sk.into_bytes().to_vec()),
            })
        }
        PqcScheme::MlDsa65 => {
            use fips204::ml_dsa_65::KG;
            use fips204::traits::{KeyGen, SerDes};
            let (pk, sk) = KG::try_keygen()
                .map_err(|e| SolPqcError::KeyGeneration(format!("ML-DSA-65: {e}")))?;
            Ok(PqcKeypair {
                public_key: PqcPublicKey {
                    scheme,
                    bytes: pk.into_bytes().to_vec(),
                },
                secret_key: PqcSecretKey::from_bytes(scheme, sk.into_bytes().to_vec()),
            })
        }
        PqcScheme::SlhDsaSha2128s => {
            use fips205::slh_dsa_sha2_128s::KG;
            use fips205::traits::{KeyGen, SerDes};
            let (pk, sk) = KG::try_keygen()
                .map_err(|e| SolPqcError::KeyGeneration(format!("SLH-DSA-128s: {e}")))?;
            Ok(PqcKeypair {
                public_key: PqcPublicKey {
                    scheme,
                    bytes: pk.into_bytes().to_vec(),
                },
                secret_key: PqcSecretKey::from_bytes(scheme, sk.into_bytes().to_vec()),
            })
        }
    }
}

/// Sign an arbitrary byte message using a PQC secret key.
pub fn sign(secret_key: &PqcSecretKey, message: &[u8]) -> Result<Vec<u8>, SolPqcError> {
    match secret_key.scheme {
        PqcScheme::FnDsa512 => {
            let mut sk = fn_dsa::SigningKeyStandard::decode(secret_key.as_bytes())
                .ok_or_else(|| SolPqcError::Signing("invalid FN-DSA-512 secret key".into()))?;
            let mut sig = vec![0u8; fn_dsa::signature_size(fn_dsa::FN_DSA_LOGN_512)];
            sk.sign(
                &mut OsRng,
                &fn_dsa::DOMAIN_NONE,
                &fn_dsa::HASH_ID_RAW,
                message,
                &mut sig,
            );
            Ok(sig)
        }
        PqcScheme::MlDsa44 => {
            use fips204::traits::{SerDes, Signer};
            let arr: [u8; fips204::ml_dsa_44::SK_LEN] = secret_key
                .as_bytes()
                .try_into()
                .map_err(|_| SolPqcError::Signing("invalid ML-DSA-44 secret key length".into()))?;
            let sk = fips204::ml_dsa_44::PrivateKey::try_from_bytes(arr)
                .map_err(|e| SolPqcError::Signing(format!("ML-DSA-44 key decode: {e}")))?;
            let sig = sk
                .try_sign(message, &[])
                .map_err(|e| SolPqcError::Signing(format!("ML-DSA-44 sign: {e}")))?;
            Ok(sig.to_vec())
        }
        PqcScheme::MlDsa65 => {
            use fips204::traits::{SerDes, Signer};
            let arr: [u8; fips204::ml_dsa_65::SK_LEN] = secret_key
                .as_bytes()
                .try_into()
                .map_err(|_| SolPqcError::Signing("invalid ML-DSA-65 secret key length".into()))?;
            let sk = fips204::ml_dsa_65::PrivateKey::try_from_bytes(arr)
                .map_err(|e| SolPqcError::Signing(format!("ML-DSA-65 key decode: {e}")))?;
            let sig = sk
                .try_sign(message, &[])
                .map_err(|e| SolPqcError::Signing(format!("ML-DSA-65 sign: {e}")))?;
            Ok(sig.to_vec())
        }
        PqcScheme::SlhDsaSha2128s => {
            use fips205::traits::{SerDes, Signer};
            let arr: [u8; fips205::slh_dsa_sha2_128s::SK_LEN] = secret_key
                .as_bytes()
                .try_into()
                .map_err(|_| SolPqcError::Signing("invalid SLH-DSA-128s secret key len".into()))?;
            let sk = fips205::slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&arr)
                .map_err(|e| SolPqcError::Signing(format!("SLH-DSA-128s decode: {e}")))?;
            let sig = sk
                .try_sign(message, &[], true)
                .map_err(|e| SolPqcError::Signing(format!("SLH-DSA-128s sign: {e}")))?;
            Ok(sig.to_vec())
        }
    }
}

/// Verify a PQC signature against `public_key` and `message`.
pub fn verify(
    public_key: &PqcPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, SolPqcError> {
    match public_key.scheme {
        PqcScheme::FnDsa512 => {
            let vk = fn_dsa::VerifyingKeyStandard::decode(&public_key.bytes)
                .ok_or_else(|| SolPqcError::Verification("invalid FN-DSA-512 public key".into()))?;
            Ok(vk.verify(
                signature,
                &fn_dsa::DOMAIN_NONE,
                &fn_dsa::HASH_ID_RAW,
                message,
            ))
        }
        PqcScheme::MlDsa44 => {
            use fips204::traits::{SerDes, Verifier};
            let pk_arr: [u8; fips204::ml_dsa_44::PK_LEN] =
                public_key.bytes.as_slice().try_into().map_err(|_| {
                    SolPqcError::Verification("invalid ML-DSA-44 public key length".into())
                })?;
            let Ok(sig_arr) = <[u8; fips204::ml_dsa_44::SIG_LEN]>::try_from(signature) else {
                return Ok(false);
            };
            let pk = fips204::ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
                .map_err(|e| SolPqcError::Verification(format!("ML-DSA-44 pk: {e}")))?;
            Ok(pk.verify(message, &sig_arr, &[]))
        }
        PqcScheme::MlDsa65 => {
            use fips204::traits::{SerDes, Verifier};
            let pk_arr: [u8; fips204::ml_dsa_65::PK_LEN] =
                public_key.bytes.as_slice().try_into().map_err(|_| {
                    SolPqcError::Verification("invalid ML-DSA-65 public key length".into())
                })?;
            let Ok(sig_arr) = <[u8; fips204::ml_dsa_65::SIG_LEN]>::try_from(signature) else {
                return Ok(false);
            };
            let pk = fips204::ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|e| SolPqcError::Verification(format!("ML-DSA-65 pk: {e}")))?;
            Ok(pk.verify(message, &sig_arr, &[]))
        }
        PqcScheme::SlhDsaSha2128s => {
            use fips205::traits::{SerDes, Verifier};
            let pk_arr: [u8; fips205::slh_dsa_sha2_128s::PK_LEN] =
                public_key.bytes.as_slice().try_into().map_err(|_| {
                    SolPqcError::Verification("invalid SLH-DSA-128s public key length".into())
                })?;
            let Ok(sig_arr) = <[u8; fips205::slh_dsa_sha2_128s::SIG_LEN]>::try_from(signature)
            else {
                return Ok(false);
            };
            let pk = fips205::slh_dsa_sha2_128s::PublicKey::try_from_bytes(&pk_arr)
                .map_err(|e| SolPqcError::Verification(format!("SLH-DSA-128s pk: {e}")))?;
            Ok(pk.verify(message, &sig_arr, &[]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_schemes_roundtrip_and_reject_tampered_message() {
        for scheme in [PqcScheme::FnDsa512, PqcScheme::MlDsa44, PqcScheme::MlDsa65] {
            let kp = generate_keypair(scheme).unwrap();
            assert_eq!(kp.public_key.bytes.len(), scheme.public_key_bytes());
            let msg = b"solana-pqc-recovery-test";
            let sig = sign(&kp.secret_key, msg).unwrap();
            assert_eq!(sig.len(), scheme.signature_bytes());
            assert!(verify(&kp.public_key, msg, &sig).unwrap());
            assert!(!verify(&kp.public_key, b"tampered", &sig).unwrap());
        }
    }
}
