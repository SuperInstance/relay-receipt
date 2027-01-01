//! The relay chain: the ordered path of receipts from an origin, with
//! provenance and divergence as first-class reads.

use honest_core::{Anchor, Cert, Chain, Digest, Value};

use crate::origin::OriginFact;
use crate::relay::{PerspectiveFilter, RelayReceipt};

/// Why a relay chain is not sound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainFault {
    /// The chain was presented without an origin: no root, nothing to bind.
    MissingOrigin,
    /// The origin names no agent — an origin that cannot have been spoken.
    ForgedOrigin,
    /// Hop `n` names no relayer.
    EmptyRelayer {
        /// The 0-based hop index.
        hop: usize,
    },
    /// Hop 0 does not reference the origin's digest as its predecessor.
    OrphanFirstHop {
        /// The 0-based hop index (always 0).
        hop: usize,
    },
    /// Hop `n` does not reference hop `n-1`'s digest as its predecessor.
    MissingPredecessor {
        /// The 0-based hop index.
        hop: usize,
    },
    /// Hop `n` claims an incoming fact different from the chain head at
    /// that point.
    IncomingMismatch {
        /// The 0-based hop index.
        hop: usize,
    },
    /// The presented fact's digest is not the chain's final outgoing digest.
    HeadMismatch {
        /// The digest the fact was presented with.
        presented: Digest,
        /// The digest the chain actually ends at.
        chain: Digest,
    },
}

impl ChainFault {
    /// The hop index this fault names, if it names one.
    pub const fn hop(&self) -> Option<usize> {
        match self {
            Self::EmptyRelayer { hop }
            | Self::OrphanFirstHop { hop }
            | Self::MissingPredecessor { hop }
            | Self::IncomingMismatch { hop } => Some(*hop),
            Self::MissingOrigin | Self::ForgedOrigin | Self::HeadMismatch { .. } => None,
        }
    }

    /// A certificate naming the break: kind `"relay-chain"`, unit
    /// `"hops"`, bound = the hop this fault names, or the chain's hop count
    /// for faults that name none.
    pub fn cert(&self, chain_len: usize) -> Cert {
        let n = self.hop().unwrap_or(chain_len) as i64;
        Cert::new("relay-chain", "hops", Value::int(n))
    }
}

impl core::fmt::Display for ChainFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingOrigin => f.write_str("chain presented without an origin"),
            Self::ForgedOrigin => f.write_str("origin names no agent: forged"),
            Self::EmptyRelayer { hop } => write!(f, "hop {hop} names no relayer"),
            Self::OrphanFirstHop { hop } => {
                write!(f, "hop {hop} does not reference the origin's digest")
            }
            Self::MissingPredecessor { hop } => {
                write!(f, "hop {hop} does not reference its predecessor")
            }
            Self::IncomingMismatch { hop } => {
                write!(
                    f,
                    "hop {hop} claims an incoming fact other than the chain head"
                )
            }
            Self::HeadMismatch { presented, chain } => write!(
                f,
                "presented fact {:?} is not the chain's final fact {:?}",
                presented, chain
            ),
        }
    }
}

/// One relay hop in the provenance path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HopReport {
    /// The 0-based position of this relay in the chain.
    pub index: usize,
    /// The agent who relayed.
    pub relayer: String,
    /// What this teller emphasized or dropped.
    pub filter: PerspectiveFilter,
    /// Trust weight of the edge this hop crossed.
    pub edge_trust_weight: u64,
}

/// The full path a fact took: who said it first, who relayed it, what each
/// teller emphasized or dropped, and how much each edge was trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenancePath {
    /// The agent path: the origin first, then each relayer in order.
    pub path: Vec<String>,
    /// Per-hop reports (empty if the fact never left its origin).
    pub hops: Vec<HopReport>,
}

/// One hop's drift: whether the content digest changed, and what the teller
/// emphasized or dropped. Drift is recorded, not hidden.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HopDrift {
    /// The 0-based position of this relay in the chain.
    pub hop: usize,
    /// Digest of the fact this hop received.
    pub from_digest: Digest,
    /// Digest of the fact this hop emitted.
    pub to_digest: Digest,
    /// Whether the content digest changed at this hop (the story drifted).
    pub content_changed: bool,
    /// What the teller emphasized (what got more words).
    pub emphasized: Vec<String>,
    /// What the teller dropped or abbreviated.
    pub dropped: Vec<String>,
    /// Trust weight of the edge this hop crossed.
    pub edge_trust_weight: u64,
}

/// The ordered path of relay receipts from an origin.
///
/// The chain is bound two ways: explicitly (every hop's `predecessor_ref`
/// names its predecessor's digest) and cryptographically (`chain_head`
/// replays honest-core's domain-separated SHA-256 chain over the receipts,
/// rooted at the origin's canonical encoding — the family's chain machinery,
/// not a reinvention).
#[derive(Clone, Debug)]
pub struct RelayChain {
    origin: OriginFact,
    hops: Vec<RelayReceipt>,
}

impl RelayChain {
    /// A chain at its origin, before any relay.
    pub fn new(origin: OriginFact) -> Self {
        Self {
            origin,
            hops: Vec::new(),
        }
    }

    /// The origin fact.
    pub fn origin(&self) -> &OriginFact {
        &self.origin
    }

    /// The relay receipts, in order.
    pub fn hops(&self) -> &[RelayReceipt] {
        &self.hops
    }

    /// The fact head: the digest of the fact the chain currently ends at —
    /// the origin's content digest if there are no hops, else the last hop's
    /// outgoing digest. Fact digests identify statement CONTENT at every
    /// stage; receipt records identify the utterance (who, when, filter).
    pub fn fact_head(&self) -> Digest {
        self.hops
            .last()
            .map_or(self.origin.content_digest, |h| h.outgoing_fact_digest)
    }

    /// The honest-core chain head: SHA-256 chain over the origin (as genesis)
    /// and every hop row, domain `"relay-receipt/v1"`.
    pub fn chain_head(&self) -> Digest {
        self.chain().head()
    }

    /// The anchor a third party needs to verify the chain out of band.
    pub fn anchor(&self) -> Anchor {
        self.chain().anchor()
    }

    /// Canonical persisted image of this chain (`RLYCH1`).
    pub fn to_bytes(&self) -> Vec<u8> {
        crate::persist::encode_chain(self)
    }

    /// Strict decode of a persisted image. Refuses non-canonical and
    /// tampered bytes. The stored verdict inside the image is not trusted;
    /// use [`crate::replay_anchored`] to re-derive it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, crate::persist::DecodeError> {
        Ok(crate::persist::decode_chain(bytes)?.chain)
    }

    /// Rebuild the honest-core chain: origin as genesis, every hop as a row.
    fn chain(&self) -> Chain<'static> {
        let mut c = Chain::new(crate::DOMAIN, &self.origin.encode_vec());
        for h in &self.hops {
            c.append(h);
        }
        c
    }

    /// Validate and append one hop: it must reference the current record
    /// head as predecessor and the current fact head as incoming.
    pub fn push(&mut self, hop: RelayReceipt) -> Result<Digest, ChainFault> {
        self.validate_one(&hop, self.hops.len())?;
        self.hops.push(hop);
        Ok(self.hops.last().expect("just pushed").digest())
    }

    /// A chain from its parts, validated whole: origin bound to every first
    /// hop, every hop bound to its predecessor.
    pub fn from_parts(origin: OriginFact, hops: Vec<RelayReceipt>) -> Result<Self, ChainFault> {
        if origin.origin_agent.is_empty() {
            return Err(ChainFault::ForgedOrigin);
        }
        for (i, hop) in hops.iter().enumerate() {
            if hop.relayer_id.is_empty() {
                return Err(ChainFault::EmptyRelayer { hop: i });
            }
            self_validate(i, &origin, &hops[..i], hop)?;
        }
        Ok(Self { origin, hops })
    }

    /// The full agent path, per-hop perspective filters, and per-edge trust.
    pub fn provenance(&self) -> ProvenancePath {
        let mut path = vec![self.origin.origin_agent.clone()];
        let hops = self
            .hops
            .iter()
            .enumerate()
            .map(|(i, h)| {
                path.push(h.relayer_id.clone());
                HopReport {
                    index: i,
                    relayer: h.relayer_id.clone(),
                    filter: h.perspective_filter.clone(),
                    edge_trust_weight: h.edge_trust_weight,
                }
            })
            .collect();
        ProvenancePath { path, hops }
    }

    /// Where and how the story drifted across relays: one record per hop
    /// with the content-digest change and the salience annotation. The drift
    /// is informative — it says what each teller cared about.
    pub fn divergence(&self) -> Vec<HopDrift> {
        self.hops
            .iter()
            .enumerate()
            .map(|(i, h)| HopDrift {
                hop: i,
                from_digest: h.incoming_fact_digest,
                to_digest: h.outgoing_fact_digest,
                content_changed: h.incoming_fact_digest != h.outgoing_fact_digest,
                emphasized: h.perspective_filter.emphasized.clone(),
                dropped: h.perspective_filter.dropped.clone(),
                edge_trust_weight: h.edge_trust_weight,
            })
            .collect()
    }

    fn validate_one(&self, hop: &RelayReceipt, index: usize) -> Result<(), ChainFault> {
        if hop.relayer_id.is_empty() {
            return Err(ChainFault::EmptyRelayer { hop: index });
        }
        self_validate(index, &self.origin, &self.hops, hop)
    }
}

/// The binding checks for hop `index`: its predecessor reference names the
/// origin (hop 0) or the previous receipt, and its incoming fact is the
/// current fact head.
fn self_validate(
    index: usize,
    origin: &OriginFact,
    prior: &[RelayReceipt],
    hop: &RelayReceipt,
) -> Result<(), ChainFault> {
    let expected_pred = if index == 0 {
        origin.digest()
    } else {
        prior[index - 1].digest()
    };
    let expected_incoming = if index == 0 {
        origin.content_digest
    } else {
        prior[index - 1].outgoing_fact_digest
    };
    if hop.predecessor_ref != expected_pred {
        return Err(if index == 0 {
            ChainFault::OrphanFirstHop { hop: index }
        } else {
            ChainFault::MissingPredecessor { hop: index }
        });
    }
    if hop.incoming_fact_digest != expected_incoming {
        return Err(ChainFault::IncomingMismatch { hop: index });
    }
    Ok(())
}
