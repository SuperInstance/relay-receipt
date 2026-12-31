//! The kill: negative controls. A no-provenance "shared fact" must NEVER
//! verify Relayed; a broken/forged chain must NEVER verify valid.

mod common;

use common::*;
use receipt_ledger::payload_sha256;
use relay_receipt::*;

#[test]
fn shared_fact_without_chain_is_view_from_nowhere_never_relayed() {
    let v = verify_relayed(shared_fact());
    assert_eq!(v, RelayVerdict::ViewFromNowhere);
    // THE KILL, stated explicitly:
    assert_ne!(v, RelayVerdict::Relayed);
    assert!(!v.honest_verdict().accepted());
}

#[test]
fn shared_fact_with_a_real_content_digest_still_view_from_nowhere() {
    // Even when the asserted content is exactly what a real chain ends at,
    // presenting it with no origin-relay provenance is the view from nowhere.
    let v = verify_relayed(PresentedFact::Shared {
        content_digest: origin().digest(),
    });
    assert_eq!(v, RelayVerdict::ViewFromNowhere);
    assert_ne!(v, RelayVerdict::Relayed);
    assert!(!v.honest_verdict().accepted());
}

#[test]
fn view_from_nowhere_maps_to_refusal_not_acceptance() {
    let v = verify_relayed(shared_fact()).honest_verdict();
    assert!(!v.accepted());
    assert_eq!(v.refusal(), Some(honest_core::Refusal::UncertifiedClaim));
}

#[test]
fn hop_missing_its_predecessor_reference_is_broken_never_valid() {
    let mut broken = hop_c();
    broken.predecessor_ref = [0u8; 32]; // hop_c no longer references hop_b
    let v = verify_relayed(PresentedFact::Chained {
        origin: Some(origin()),
        hops: vec![hop_b(), broken],
        content_digest: payload_sha256(b"the river is rising"),
    });
    assert_eq!(
        v,
        RelayVerdict::BrokenChain {
            fault: ChainFault::MissingPredecessor { hop: 1 }
        }
    );
    assert_ne!(v, RelayVerdict::Relayed);
    assert!(!v.honest_verdict().accepted());
}

#[test]
fn first_hop_not_bound_to_the_origin_is_broken() {
    let mut orphan = hop_b();
    orphan.predecessor_ref = [0u8; 32];
    let v = verify_relayed(PresentedFact::Chained {
        origin: Some(origin()),
        hops: vec![orphan],
        content_digest: hop_b().outgoing_fact_digest,
    });
    assert_eq!(
        v,
        RelayVerdict::BrokenChain {
            fault: ChainFault::OrphanFirstHop { hop: 0 }
        }
    );
    assert_ne!(v, RelayVerdict::Relayed);
    assert!(!v.honest_verdict().accepted());
}

#[test]
fn forged_origin_empty_agent_is_broken() {
    let forged = OriginFact::new("", b"the river is rising", 100);
    let v = verify_relayed(PresentedFact::Chained {
        origin: Some(forged),
        hops: vec![RelayReceipt::new(
            "agent-b",
            [0u8; 32],
            b"x",
            150,
            PerspectiveFilter::default(),
            9,
            [0u8; 32],
        )],
        content_digest: [0u8; 32],
    });
    assert_eq!(
        v,
        RelayVerdict::BrokenChain {
            fault: ChainFault::ForgedOrigin
        }
    );
    assert_ne!(v, RelayVerdict::Relayed);
    assert!(!v.honest_verdict().accepted());
}

#[test]
fn chain_presented_without_an_origin_is_broken() {
    let v = verify_relayed(PresentedFact::Chained {
        origin: None,
        hops: vec![hop_b()],
        content_digest: hop_b().outgoing_fact_digest,
    });
    assert_eq!(
        v,
        RelayVerdict::BrokenChain {
            fault: ChainFault::MissingOrigin
        }
    );
    assert_ne!(v, RelayVerdict::Relayed);
}

#[test]
fn presented_fact_that_is_not_the_chain_head_is_broken() {
    // The chain is sound, but the fact presented is not what the chain ends
    // at: the chain proves something else.
    let v = verify_relayed(PresentedFact::Chained {
        origin: Some(origin()),
        hops: vec![hop_b(), hop_c()],
        content_digest: payload_sha256(b"some other statement entirely"),
    });
    match v {
        RelayVerdict::BrokenChain {
            fault: ChainFault::HeadMismatch { .. },
        } => {}
        other => panic!("expected HeadMismatch, got {other:?}"),
    }
    assert_ne!(v, RelayVerdict::Relayed);
    assert!(!v.honest_verdict().accepted());
}

#[test]
fn hop_claiming_the_wrong_incoming_fact_is_broken() {
    // predecessor_ref is correct, but the incoming fact is a lie.
    let mut lying = hop_b();
    lying.incoming_fact_digest = payload_sha256(b"a fact nobody stated");
    let v = verify_relayed(PresentedFact::Chained {
        origin: Some(origin()),
        hops: vec![lying],
        content_digest: hop_b().outgoing_fact_digest,
    });
    assert_eq!(
        v,
        RelayVerdict::BrokenChain {
            fault: ChainFault::IncomingMismatch { hop: 0 }
        }
    );
    assert_ne!(v, RelayVerdict::Relayed);
    assert!(!v.honest_verdict().accepted());
}

#[test]
fn hop_naming_no_relayer_is_broken() {
    let mut nameless = hop_b();
    nameless.relayer_id = String::new();
    let v = verify_relayed(PresentedFact::Chained {
        origin: Some(origin()),
        hops: vec![nameless],
        content_digest: hop_b().outgoing_fact_digest,
    });
    assert_eq!(
        v,
        RelayVerdict::BrokenChain {
            fault: ChainFault::EmptyRelayer { hop: 0 }
        }
    );
    assert_ne!(v, RelayVerdict::Relayed);
}

#[test]
fn no_broken_chain_ever_maps_to_acceptance() {
    let broken = [
        RelayVerdict::BrokenChain {
            fault: ChainFault::MissingOrigin,
        },
        RelayVerdict::BrokenChain {
            fault: ChainFault::ForgedOrigin,
        },
        RelayVerdict::BrokenChain {
            fault: ChainFault::EmptyRelayer { hop: 0 },
        },
        RelayVerdict::BrokenChain {
            fault: ChainFault::OrphanFirstHop { hop: 0 },
        },
        RelayVerdict::BrokenChain {
            fault: ChainFault::MissingPredecessor { hop: 1 },
        },
        RelayVerdict::BrokenChain {
            fault: ChainFault::IncomingMismatch { hop: 0 },
        },
        RelayVerdict::BrokenChain {
            fault: ChainFault::HeadMismatch {
                presented: [0u8; 32],
                chain: [1u8; 32],
            },
        },
    ];
    for v in broken {
        assert_ne!(v, RelayVerdict::Relayed);
        assert_ne!(v, RelayVerdict::ViewFromNowhere);
        assert!(!v.honest_verdict().accepted());
        assert!(!v.honest_verdict_certed(2).accepted());
    }
}
