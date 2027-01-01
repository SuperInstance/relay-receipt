//! Anchored replay: re-walk a persisted chain from a named anchor and
//! re-derive the verdict. The stored verdict is never trusted.

use honest_core::{Anchor, Fault, Outcome, Verifier};

use crate::persist::{decode_chain, DecodeError, PersistedChain};
use crate::verify::{verify_relayed, PresentedFact, RelayVerdict};

/// Why anchored replay refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayFault {
    /// The image did not decode.
    Decode(DecodeError),
    /// The named anchor is not the chain's anchor.
    AnchorMismatch,
    /// honest-core's verifier named a bad record.
    Chain(Fault),
    /// The stored verdict differs from the re-derived verdict.
    StoredVerdictMismatch {
        /// Verdict written in the image.
        stored: Box<RelayVerdict>,
        /// Verdict re-derived from the decoded chain.
        rederived: Box<RelayVerdict>,
    },
}

impl core::fmt::Display for ReplayFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "replay refused decode: {e}"),
            Self::AnchorMismatch => f.write_str("named anchor does not match the persisted chain"),
            Self::Chain(fault) => write!(
                f,
                "anchored replay failed at seq {}: {:?}",
                fault.seq, fault.kind
            ),
            Self::StoredVerdictMismatch { stored, rederived } => write!(
                f,
                "stored verdict {stored} differs from re-derived verdict {rederived}"
            ),
        }
    }
}

impl std::error::Error for ReplayFault {}

/// Re-walk `bytes` from `anchor` and return the re-derived verdict.
///
/// The stored verdict is compared and then discarded. A mismatch is a
/// refusal. The returned verdict is always the re-derived one.
pub fn replay_anchored(bytes: &[u8], anchor: &Anchor) -> Result<RelayVerdict, ReplayFault> {
    let persisted = decode_chain(bytes).map_err(ReplayFault::Decode)?;
    replay_persisted(&persisted, anchor)
}

/// Replay an already decoded image against a named anchor.
pub fn replay_persisted(
    persisted: &PersistedChain,
    anchor: &Anchor,
) -> Result<RelayVerdict, ReplayFault> {
    if persisted.anchor != *anchor || persisted.chain.anchor() != *anchor {
        return Err(ReplayFault::AnchorMismatch);
    }

    let origin_bytes = persisted.chain.origin().encode_vec();
    let mut verifier =
        Verifier::new(crate::DOMAIN, &origin_bytes, Some(anchor)).map_err(ReplayFault::Chain)?;
    for hop in persisted.chain.hops() {
        verifier.push(hop, None, true).map_err(ReplayFault::Chain)?;
    }
    match verifier.finish().map_err(ReplayFault::Chain)? {
        Outcome::Anchored { .. } => {}
        Outcome::Unanchored { .. } => {
            return Err(ReplayFault::AnchorMismatch);
        }
    }

    let rederived = verify_relayed(PresentedFact::Chained {
        origin: Some(persisted.chain.origin().clone()),
        hops: persisted.chain.hops().to_vec(),
        content_digest: persisted.chain.fact_head(),
    });
    if persisted.stored_verdict != rederived {
        return Err(ReplayFault::StoredVerdictMismatch {
            stored: Box::new(persisted.stored_verdict),
            rederived: Box::new(rederived),
        });
    }
    Ok(rederived)
}
