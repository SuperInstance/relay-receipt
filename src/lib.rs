//! # relay-receipt
//!
//! Provenance chains for relayed statements: records how a fact drifted
//! across tellers.
//!
//! Agents don't share state — they play the telephone game, and that is the
//! correct ontology, not a bug. A shared blackboard assumes a view from
//! nowhere: one state, one truth, all minds reading the same cell. Reality
//! has a perspective: each mind is on its own sequence, and the only true
//! sync is the tick. When B tells C what A said, the relay is a NEW fact
//! whose provenance chain is A->B->C; the facts that stood out to B get more
//! words, the unimportant facts get abbreviated. The drift is INFORMATIVE:
//! it says what each teller cared about.
//!
//! This crate makes the telephone game a first-class primitive:
//!
//! - `OriginFact` — the original statement: who said it, the digest of the
//!   content, the tick.
//! - `RelayReceipt` — one relay hop: the relayer, the incoming and outgoing
//!   fact digests, the `PerspectiveFilter` (what was emphasized/dropped),
//!   the edge trust weight, the tick — and an explicit `predecessor_ref`
//!   binding the hop to its predecessor (the origin for hop 0, the previous
//!   receipt after that).
//! - `RelayChain` — the ordered path from the origin. `provenance()` gives
//!   the full agent path + per-hop filters + per-edge trust; `divergence()`
//!   records where and how the story drifted. The drift is recorded, not
//!   hidden.
//! - `verify_relayed` — a presented fact verifies as `RelayVerdict::Relayed`
//!   only with a full, unbroken chain; a "shared fact" with no provenance
//!   verifies `RelayVerdict::ViewFromNowhere`, never Relayed (the kill); a
//!   hop missing its predecessor reference or a forged origin verifies
//!   `RelayVerdict::BrokenChain`.
//!
//! The chain is bound cryptographically on honest-core's domain-separated
//! SHA-256 chain (`RelayChain::chain_head`, rooted at the origin's canonical
//! encoding) and structurally by explicit predecessor references. Content
//! digests are `receipt-ledger`'s `payload_sha256`; verdicts map to
//! honest-core's closed `Verdict`/`Refusal` vocabulary. Nothing here
//! reimplements the family's chain.
//!
//! ## What this does not do
//!
//! - It does not distribute anchors out of band; `RelayChain::anchor()`
//!   exposes them, anchored replay verification is the next stage.
//! - It does not decode persisted images; encodings are canonical and
//!   deterministic, persistence comes later.
//! - It does not judge whether a relay was *faithful* — only whether its
//!   provenance is present and unbroken. The filter says what was emphasized;
//!   whether that was right is a trust question for later stages.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod chain;
pub mod origin;
pub mod relay;
pub mod verify;

pub use chain::{ChainFault, HopDrift, HopReport, ProvenancePath, RelayChain};
pub use origin::OriginFact;
pub use relay::{PerspectiveFilter, RelayReceipt};
pub use verify::{verify_relayed, PresentedFact, RelayVerdict};

/// Domain separator for this crate's chain. Changing it changes every head
/// (family convention: domain-separated SHA-256 chains).
pub const DOMAIN: &[u8] = b"relay-receipt/v1";

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
