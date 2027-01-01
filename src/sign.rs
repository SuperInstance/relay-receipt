//! Agent signatures over relay records.
//!
//! Stage 2 binds relayer identity with a **keyed commitment**: SHA-256 over
//! a sub-domain, the agent's key, the agent id, and the record digest. This
//! is the same honest scope as `witness-receipt`'s attestation. It is not
//! Ed25519 and it is not a public-key signature. A verifier that holds the
//! registered key can check key possession and the binding to the named
//! agent and record. It cannot check identity against a public key, and it
//! does not survive key compromise.

use honest_core::{Digest, Sha256};

/// Sub-domain for relay keyed commitments.
pub const SIGN_DOMAIN: &[u8] = b"relay-receipt/v1/sig";

/// An agent's signing key: 32 secret bytes. Registration is out of band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayKey([u8; 32]);

impl RelayKey {
    /// From fixed bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A keyed commitment binding one agent id to one record digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSignature {
    /// The agent id this signature claims.
    pub agent_id: String,
    /// Digest of the origin or hop record that was signed.
    pub record_digest: Digest,
    /// The keyed commitment.
    pub commitment: Digest,
}

/// Why a signature was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureFault {
    /// The signature names a different agent than the record.
    AgentMismatch,
    /// The signature names a different record digest.
    RecordMismatch,
    /// The commitment does not recompute under the registered key.
    Forged,
}

impl core::fmt::Display for SignatureFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AgentMismatch => f.write_str("signature agent id does not match the record"),
            Self::RecordMismatch => {
                f.write_str("signature record digest does not match the record")
            }
            Self::Forged => f.write_str("signature commitment does not recompute under the key"),
        }
    }
}

impl std::error::Error for SignatureFault {}

/// Sign `record_digest` as `agent_id` under `key`.
pub fn sign_record(key: &RelayKey, agent_id: &str, record_digest: Digest) -> AgentSignature {
    AgentSignature {
        agent_id: agent_id.to_string(),
        record_digest,
        commitment: commitment(key, agent_id, &record_digest),
    }
}

/// Verify that `sig` binds `expected_agent` and `expected_digest` under `key`.
pub fn verify_signature(
    sig: &AgentSignature,
    key: &RelayKey,
    expected_agent: &str,
    expected_digest: Digest,
) -> Result<(), SignatureFault> {
    if sig.agent_id != expected_agent {
        return Err(SignatureFault::AgentMismatch);
    }
    if sig.record_digest != expected_digest {
        return Err(SignatureFault::RecordMismatch);
    }
    if sig.commitment != commitment(key, expected_agent, &expected_digest) {
        return Err(SignatureFault::Forged);
    }
    Ok(())
}

fn commitment(key: &RelayKey, agent_id: &str, record_digest: &Digest) -> Digest {
    let len = (agent_id.len() as u32).to_le_bytes();
    Sha256::digest_parts(&[
        SIGN_DOMAIN,
        key.as_bytes(),
        &len,
        agent_id.as_bytes(),
        record_digest,
    ])
}
