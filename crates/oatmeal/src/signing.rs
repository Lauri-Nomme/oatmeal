use std::path::Path;

use anyhow::{anyhow, Context};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const SIGNATURE_SCHEMA: &str = "atl-aot-signature/1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignatureEnvelope {
    pub schema: String,
    pub algorithm: String,
    pub key_id: String,
    pub public_key: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningInfo {
    pub key_id: String,
    pub public_key: String,
}

#[derive(Clone)]
pub struct ArtifactSigner {
    key: SigningKey,
    key_id: String,
}

impl ArtifactSigner {
    /// Loads a raw 32-byte Ed25519 seed from a hex file (64 hex chars, optional 0x prefix,
    /// trailing whitespace ignored).
    pub fn load(path: &Path, key_id: &str) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read artifact signing key {}", path.display()))?;
        Self::from_seed_hex(&raw, key_id)
    }

    pub fn from_seed_hex(seed_hex: &str, key_id: &str) -> anyhow::Result<Self> {
        if key_id.trim().is_empty() {
            return Err(anyhow!("artifact signing key id must not be empty"));
        }
        let trimmed = seed_hex.trim().trim_start_matches("0x");
        let bytes = hex::decode(trimmed).context("artifact signing key must be hex-encoded")?;
        if bytes.len() != 32 {
            return Err(anyhow!(
                "artifact signing key must be a 32-byte Ed25519 seed (64 hex chars), got {} bytes",
                bytes.len()
            ));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        Ok(Self {
            key: SigningKey::from_bytes(&seed),
            key_id: key_id.to_string(),
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }

    pub fn sign_manifest(&self, manifest_bytes: &[u8]) -> SignatureEnvelope {
        let sig = self.key.sign(manifest_bytes);
        SignatureEnvelope {
            schema: SIGNATURE_SCHEMA.into(),
            algorithm: "ed25519".into(),
            key_id: self.key_id.clone(),
            public_key: self.public_key_hex(),
            signature: hex::encode(sig.to_bytes()),
        }
    }
}

/// Verifies a detached signature envelope over the exact `manifest.json` bytes and checks that
/// the envelope's public key matches the pinned trusted key.
#[allow(dead_code)]
pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    envelope: &SignatureEnvelope,
    trusted_public_key_hex: &str,
) -> anyhow::Result<()> {
    if envelope.schema != SIGNATURE_SCHEMA {
        return Err(anyhow!(
            "unsupported signature schema {:?}",
            envelope.schema
        ));
    }
    if envelope.algorithm != "ed25519" {
        return Err(anyhow!(
            "unsupported signature algorithm {:?}",
            envelope.algorithm
        ));
    }
    if envelope.public_key.to_ascii_lowercase() != trusted_public_key_hex.to_ascii_lowercase() {
        return Err(anyhow!("signature public key does not match trusted key"));
    }
    let pk_bytes = hex::decode(&envelope.public_key).context("decode public key")?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| anyhow!("public key must be 32 bytes"))?;
    let verifying = VerifyingKey::from_bytes(&pk_arr).context("invalid Ed25519 public key")?;
    let sig_bytes = hex::decode(&envelope.signature).context("decode signature")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow!("signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying
        .verify_strict(manifest_bytes, &sig)
        .map_err(|e| anyhow!("manifest signature verification failed: {e}"))
}

pub fn envelope_json(envelope: &SignatureEnvelope) -> anyhow::Result<String> {
    Ok(serde_json::to_string(envelope)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = "0101010101010101010101010101010101010101010101010101010101010101";

    #[test]
    fn sign_verify_and_tamper_detection() {
        let signer = ArtifactSigner::from_seed_hex(SEED, "unit-1").unwrap();
        let data = br#"{"schema":"atl-aot-artifact/1"}"#;
        let env = signer.sign_manifest(data);
        assert_eq!(env.algorithm, "ed25519");
        assert_eq!(env.key_id, "unit-1");
        verify_manifest_signature(data, &env, &signer.public_key_hex()).unwrap();
        let mut tampered = data.to_vec();
        tampered[1] = b'x';
        assert!(verify_manifest_signature(&tampered, &env, &signer.public_key_hex()).is_err());
        assert!(verify_manifest_signature(data, &env, &"00".repeat(32)).is_err());
    }
}
