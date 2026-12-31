#![allow(dead_code)]
//! Shared scenario: the A->B->C telephone game, used by every test file.

use receipt_ledger::payload_sha256;
use relay_receipt::{OriginFact, PerspectiveFilter, PresentedFact, RelayChain, RelayReceipt};

/// A said it first: "the river is rising by the mill".
pub fn origin() -> OriginFact {
    OriginFact::new("agent-a", b"the river is rising by the mill", 100)
}

/// B told C, emphasizing "rising", dropping "by the mill".
pub fn hop_b() -> RelayReceipt {
    let o = origin();
    RelayReceipt::new(
        "agent-b",
        o.content_digest,
        b"the river is rising fast",
        150,
        PerspectiveFilter::new(vec!["rising".to_string()], vec!["by the mill".to_string()]),
        9,
        o.digest(),
    )
}

/// C told D, keeping "rising", dropping everything else.
pub fn hop_c() -> RelayReceipt {
    let b = hop_b();
    RelayReceipt::new(
        "agent-c",
        b.outgoing_fact_digest,
        b"the river is rising",
        200,
        PerspectiveFilter::new(vec!["rising".to_string()], vec![]),
        7,
        b.digest(),
    )
}

/// The full, sound A->B->C chain.
pub fn abc_chain() -> RelayChain {
    RelayChain::from_parts(origin(), vec![hop_b(), hop_c()]).expect("abc chain is sound")
}

/// The A->B->C chain as presented: the fact C emitted, with its chain.
pub fn abc_presented() -> PresentedFact {
    PresentedFact::Chained {
        origin: Some(origin()),
        hops: vec![hop_b(), hop_c()],
        content_digest: payload_sha256(b"the river is rising"),
    }
}

/// A "shared fact": asserted as objective, with no provenance at all.
pub fn shared_fact() -> PresentedFact {
    PresentedFact::Shared {
        content_digest: payload_sha256(b"objective shared fact"),
    }
}
