//! Witness cross-checking of perspective filters.
//!
//! A witness receipt attests the filter a hop applied: the hop digest, the
//! filter digest, and a keyed commitment under the witness key. Cross-check
//! recomputes both digests from the hop and refuses a mismatch. This does
//! not depend on the `witness-receipt` crate; it is a local attestation of
//! the filter annotation. It does not prove the witness perceived the relay.

use honest_core::{Digest, Sha256};

use crate::relay::RelayReceipt;
use crate::sign::RelayKey;

/// Sub-domain for filter-witness keyed commitments.
pub const FILTER_WITNESS_DOMAIN: &[u8] = b"relay-receipt/v1/filter-witness";

/// A witness attestation of one hop's perspective filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterWitness {
    /// Who attested.
    pub witness_id: String,
    /// Digest of the hop record whose filter was attested.
    pub hop_digest: Digest,
    /// Digest of the attested filter.
    pub filter_digest: Digest,
    /// Keyed commitment under the witness key.
    pub attestation: Digest,
}

/// Why a filter witness was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessFault {
    /// The witness id was empty.
    EmptyWitness,
    /// The receipt names a different hop.
    HopMismatch,
    /// The attested filter digest is not the hop's filter digest.
    FilterMismatch,
    /// The attestation does not recompute under the witness key.
    Forged,
}

impl core::fmt::Display for WitnessFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EmptyWitness => f.write_str("witness id is empty"),
            Self::HopMismatch => f.write_str("witness receipt names a different hop"),
            Self::FilterMismatch => {
                f.write_str("attested filter digest does not match the hop's filter")
            }
            Self::Forged => f.write_str("witness attestation does not recompute under the key"),
        }
    }
}

impl std::error::Error for WitnessFault {}

impl FilterWitness {
    /// Attest `hop`'s filter under `key`.
    pub fn attest(
        witness_id: &str,
        hop: &RelayReceipt,
        key: &RelayKey,
    ) -> Result<Self, WitnessFault> {
        if witness_id.is_empty() {
            return Err(WitnessFault::EmptyWitness);
        }
        let hop_digest = hop.digest();
        let filter_digest = hop.perspective_filter.digest();
        Ok(Self {
            witness_id: witness_id.to_string(),
            hop_digest,
            filter_digest,
            attestation: attestation(key, witness_id, &hop_digest, &filter_digest),
        })
    }

    /// Cross-check this receipt against `hop` and the witness `key`.
    pub fn cross_check(&self, hop: &RelayReceipt, key: &RelayKey) -> Result<(), WitnessFault> {
        if self.witness_id.is_empty() {
            return Err(WitnessFault::EmptyWitness);
        }
        if self.attestation
            != attestation(key, &self.witness_id, &self.hop_digest, &self.filter_digest)
        {
            return Err(WitnessFault::Forged);
        }
        if self.hop_digest != hop.digest() {
            return Err(WitnessFault::HopMismatch);
        }
        if self.filter_digest != hop.perspective_filter.digest() {
            return Err(WitnessFault::FilterMismatch);
        }
        Ok(())
    }
}

fn attestation(
    key: &RelayKey,
    witness_id: &str,
    hop_digest: &Digest,
    filter_digest: &Digest,
) -> Digest {
    let len = (witness_id.len() as u32).to_le_bytes();
    Sha256::digest_parts(&[
        FILTER_WITNESS_DOMAIN,
        key.as_bytes(),
        &len,
        witness_id.as_bytes(),
        hop_digest,
        filter_digest,
    ])
}
