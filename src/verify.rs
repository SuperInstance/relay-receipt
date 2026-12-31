//! Verification: a fact presented with or without provenance. The kill lives
//! here — a "shared fact" with no origin-relay chain never verifies Relayed.

use honest_core::{Refusal, Verdict};

use crate::chain::{ChainFault, RelayChain};
use crate::origin::OriginFact;
use crate::relay::RelayReceipt;

/// A fact as it is presented to a verifier.
#[derive(Clone, Debug)]
pub enum PresentedFact {
    /// A fact asserted as shared/objective with NO origin and NO relay chain:
    /// the view from nowhere. The anti-pattern this crate flags.
    Shared {
        /// Digest of the asserted content.
        content_digest: honest_core::Digest,
    },
    /// A fact presented with its claimed origin and relay chain.
    Chained {
        /// The claimed origin (`None` = a chain presented without a root).
        origin: Option<OriginFact>,
        /// The claimed relay receipts, in order.
        hops: Vec<RelayReceipt>,
        /// Digest of the content as presented now.
        content_digest: honest_core::Digest,
    },
}

/// What verification concluded about a presented fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayVerdict {
    /// Full origin + relay chain present; every hop references its
    /// predecessor; the presented content is the chain's final fact.
    Relayed,
    /// A "shared fact" presented with no origin/relay chain: the view from
    /// nowhere. Flagged — never accepted.
    ViewFromNowhere,
    /// A hop that does not reference its predecessor, a forged origin, or a
    /// presented fact that is not the chain's final fact.
    BrokenChain {
        /// Exactly what broke.
        fault: ChainFault,
    },
}

impl RelayVerdict {
    /// Map to the family's closed verdict vocabulary (honest-core):
    ///
    /// - `Relayed` -> `Verdict::Accept`
    /// - `ViewFromNowhere` -> `Verdict::refuse(Refusal::UncertifiedClaim)`:
    ///   a claim that rests on no certificate, by definition.
    /// - `BrokenChain` -> `Verdict::refuse_with(Refusal::Inconsistent, cert)`:
    ///   the data contradicts the chain's own binding rule; the certificate
    ///   names the hop the break is at (see `honest_verdict_certed`).
    pub const fn honest_verdict(&self) -> Verdict {
        match self {
            Self::Relayed => Verdict::Accept,
            Self::ViewFromNowhere => Verdict::Refuse {
                why: Refusal::UncertifiedClaim,
                cert: None,
            },
            Self::BrokenChain { .. } => Verdict::Refuse {
                why: Refusal::Inconsistent,
                cert: None,
            },
        }
    }

    /// The verdict with its certificate where one exists: a broken chain
    /// carries a `Cert` (kind `"relay-chain"`, unit `"hops"`) naming the hop
    /// the break is at.
    pub fn honest_verdict_certed(&self, chain_len: usize) -> Verdict {
        match self {
            Self::BrokenChain { fault } => {
                Verdict::refuse_with(Refusal::Inconsistent, fault.cert(chain_len))
            }
            other => other.honest_verdict(),
        }
    }
}

impl core::fmt::Display for RelayVerdict {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Relayed => f.write_str("RELAYED: full origin-relay chain verified"),
            Self::ViewFromNowhere => {
                f.write_str("VIEW-FROM-NOWHERE: shared fact with no provenance")
            }
            Self::BrokenChain { fault } => write!(f, "BROKEN-CHAIN: {fault}"),
        }
    }
}

/// Verify a presented fact.
///
/// - `PresentedFact::Shared` (no origin, no relay chain) ALWAYS verifies
///   `ViewFromNowhere`, never `Relayed`: the kill.
/// - `PresentedFact::Chained` verifies `Relayed` only when the origin is
///   present and un-forged, every hop references its predecessor, and the
///   presented content is the chain's final fact; otherwise `BrokenChain`
///   naming the exact fault.
pub fn verify_relayed(fact: PresentedFact) -> RelayVerdict {
    match fact {
        PresentedFact::Shared { .. } => RelayVerdict::ViewFromNowhere,
        PresentedFact::Chained {
            origin,
            hops,
            content_digest,
        } => {
            let origin = match origin {
                Some(o) => o,
                None => {
                    return RelayVerdict::BrokenChain {
                        fault: ChainFault::MissingOrigin,
                    }
                }
            };
            let chain = match RelayChain::from_parts(origin, hops) {
                Ok(c) => c,
                Err(fault) => return RelayVerdict::BrokenChain { fault },
            };
            if chain.fact_head() != content_digest {
                return RelayVerdict::BrokenChain {
                    fault: ChainFault::HeadMismatch {
                        presented: content_digest,
                        chain: chain.fact_head(),
                    },
                };
            }
            RelayVerdict::Relayed
        }
    }
}
