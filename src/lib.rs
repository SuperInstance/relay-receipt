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
//! Stage 2 adds persistence, anchored replay, keyed-commitment signatures,
//! and witness cross-checking of filters. The 0.1.1 verdicts are unchanged.
//!
//! ## What this does not do
//!
//! - It does not judge whether a relay was *faithful* — only whether its
//!   provenance is present and unbroken. A witness receipt can attest that
//!   a filter annotation matches the hop; whether the emphasis was warranted
//!   remains a trust question.
//! - Signatures are keyed commitments, not Ed25519. See [`sign`].
//! - Tick monotonicity, per-edge translation codes, and receipt-ledger
//!   `Ledger` integration stay later work.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod chain;
pub mod origin;
pub mod persist;
pub mod relay;
pub mod replay;
pub mod sign;
pub mod verify;
pub mod witness;

pub use chain::{ChainFault, HopDrift, HopReport, ProvenancePath, RelayChain};
pub use origin::OriginFact;
pub use persist::{decode_chain, encode_chain, DecodeError, PersistedChain, MAGIC};
pub use relay::{PerspectiveFilter, RelayReceipt};
pub use replay::{replay_anchored, replay_persisted, ReplayFault};
pub use sign::{
    sign_record, verify_signature, AgentSignature, RelayKey, SignatureFault, SIGN_DOMAIN,
};
pub use verify::{verify_relayed, PresentedFact, RelayVerdict};
pub use witness::{FilterWitness, WitnessFault, FILTER_WITNESS_DOMAIN};

/// Domain separator for this crate's chain. Changing it changes every head
/// (family convention: domain-separated SHA-256 chains).
pub const DOMAIN: &[u8] = b"relay-receipt/v1";

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
