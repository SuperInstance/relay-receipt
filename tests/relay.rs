//! Behavioral tests: the A->B->C relay, provenance, divergence, verdict mapping.

mod common;

use common::*;
use honest_core::{Refusal, Verdict};
use receipt_ledger::payload_sha256;
use relay_receipt::*;

#[test]
fn a_b_c_relay_verifies_relayed() {
    let v = verify_relayed(abc_presented());
    assert_eq!(v, RelayVerdict::Relayed);
    assert!(v.honest_verdict().accepted());
    assert_eq!(v.honest_verdict(), Verdict::Accept);
}

#[test]
fn provenance_returns_full_agent_path_filters_and_trust() {
    let p = abc_chain().provenance();
    assert_eq!(p.path, vec!["agent-a", "agent-b", "agent-c"]);
    assert_eq!(p.hops.len(), 2);
    assert_eq!(p.hops[0].index, 0);
    assert_eq!(p.hops[0].relayer, "agent-b");
    assert_eq!(p.hops[0].edge_trust_weight, 9);
    assert_eq!(p.hops[0].filter.emphasized, vec!["rising"]);
    assert_eq!(p.hops[0].filter.dropped, vec!["by the mill"]);
    assert_eq!(p.hops[1].relayer, "agent-c");
    assert_eq!(p.hops[1].edge_trust_weight, 7);
    assert_eq!(p.hops[1].filter.emphasized, vec!["rising"]);
    assert!(p.hops[1].filter.dropped.is_empty());
}

#[test]
fn divergence_records_where_and_how_the_story_drifted() {
    let d = abc_chain().divergence();
    assert_eq!(d.len(), 2);
    // Both hops retold the fact in new words: the digests changed.
    assert!(d[0].content_changed);
    assert!(d[1].content_changed);
    assert_eq!(d[0].from_digest, origin().content_digest);
    assert_eq!(d[0].to_digest, hop_b().outgoing_fact_digest);
    assert_eq!(d[1].from_digest, hop_b().outgoing_fact_digest);
    assert_eq!(d[1].to_digest, hop_c().outgoing_fact_digest);
    // The salience annotations ride along with the drift.
    assert_eq!(d[0].emphasized, vec!["rising"]);
    assert_eq!(d[0].dropped, vec!["by the mill"]);
    assert!(d[1].dropped.is_empty());
    assert_eq!(d[0].edge_trust_weight, 9);
    assert_eq!(d[1].edge_trust_weight, 7);
}

#[test]
fn salience_drift_is_recorded_not_hidden() {
    let d = abc_chain().divergence();
    // B emphasized X (rising), dropped Y (by the mill): both recorded.
    assert_eq!(d[0].emphasized, vec!["rising"]);
    assert_eq!(d[0].dropped, vec!["by the mill"]);
    assert!(d[0].content_changed);
}

#[test]
fn faithful_relay_without_filter_verifies_and_records_no_content_drift() {
    let o = origin();
    let faithful = RelayReceipt::new(
        "agent-b",
        o.content_digest,
        b"the river is rising by the mill",
        150,
        PerspectiveFilter::default(),
        9,
        o.digest(),
    );
    assert!(faithful.perspective_filter.is_empty());
    let chain = RelayChain::from_parts(o, vec![faithful]).expect("faithful relay is sound");
    let d = chain.divergence();
    assert_eq!(d.len(), 1);
    // Same bytes retold: the digest did not change; no drift, but provenance
    // is still present.
    assert!(!d[0].content_changed);
    let v = verify_relayed(PresentedFact::Chained {
        origin: Some(origin()),
        hops: vec![RelayReceipt::new(
            "agent-b",
            origin().content_digest,
            b"the river is rising by the mill",
            150,
            PerspectiveFilter::default(),
            9,
            origin().digest(),
        )],
        content_digest: payload_sha256(b"the river is rising by the mill"),
    });
    assert_eq!(v, RelayVerdict::Relayed);
}

#[test]
fn origin_only_fact_verifies_relayed_with_no_relay_hops() {
    let o = origin();
    let p = RelayChain::new(o.clone()).provenance();
    assert_eq!(p.path, vec!["agent-a"]);
    assert!(p.hops.is_empty());
    assert!(RelayChain::new(o.clone()).divergence().is_empty());
    // With no hops, the chain ends at the origin's content digest.
    let v = verify_relayed(PresentedFact::Chained {
        origin: Some(origin()),
        hops: vec![],
        content_digest: origin().content_digest,
    });
    assert_eq!(v, RelayVerdict::Relayed);
}

#[test]
fn push_binds_each_hop_to_its_predecessor() {
    let mut chain = RelayChain::new(origin());
    let d0 = chain.push(hop_b()).expect("hop_b binds to the origin");
    assert_eq!(d0, hop_b().digest());
    let d1 = chain.push(hop_c()).expect("hop_c binds to hop_b");
    assert_eq!(d1, hop_c().digest());
    // The chain-bound provenance: hop_c references hop_b's receipt digest.
    assert_eq!(chain.hops()[1].predecessor_ref, d0);
    assert_eq!(chain.hops()[0].predecessor_ref, origin().digest());

    // A hop that does not reference its predecessor is rejected at push.
    let mut bad = hop_c();
    bad.predecessor_ref = [0u8; 32];
    let mut chain2 = RelayChain::new(origin());
    chain2.push(hop_b()).unwrap();
    assert_eq!(
        chain2.push(bad),
        Err(ChainFault::MissingPredecessor { hop: 1 })
    );
}

#[test]
fn verdicts_map_to_the_family_vocabulary() {
    assert_eq!(RelayVerdict::Relayed.honest_verdict(), Verdict::Accept);

    let vfn = RelayVerdict::ViewFromNowhere.honest_verdict();
    assert_eq!(vfn.refusal(), Some(Refusal::UncertifiedClaim));
    assert!(!vfn.accepted());

    let bc = RelayVerdict::BrokenChain {
        fault: ChainFault::MissingPredecessor { hop: 1 },
    };
    let hv = bc.honest_verdict_certed(2);
    assert_eq!(hv.refusal(), Some(Refusal::Inconsistent));
    assert!(!hv.accepted());
    match hv {
        Verdict::Refuse { cert: Some(c), .. } => {
            assert_eq!(c.kind, "relay-chain");
            assert_eq!(c.unit, "hops");
            assert_eq!(c.bound.num(), 1);
        }
        _ => panic!("broken chain must carry its certificate"),
    }
}

#[test]
fn display_names_the_verdict_in_plain_language() {
    assert_eq!(
        RelayVerdict::ViewFromNowhere.to_string(),
        "VIEW-FROM-NOWHERE: shared fact with no provenance"
    );
    assert_eq!(
        RelayVerdict::BrokenChain {
            fault: ChainFault::ForgedOrigin
        }
        .to_string(),
        "BROKEN-CHAIN: origin names no agent: forged"
    );
}
