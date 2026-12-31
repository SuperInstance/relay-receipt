//! Two-run determinism: the same relay built twice produces identical
//! bytes, heads, anchors and verdicts — in-process, and (via the golden
//! pins) across runs and toolchains.

mod common;

use common::*;
use relay_receipt::*;

#[test]
fn two_builds_of_the_same_relay_produce_identical_bytes_and_verdicts() {
    let c1 = abc_chain();
    let c2 = abc_chain();
    assert_eq!(c1.origin().encode_vec(), c2.origin().encode_vec());
    assert_eq!(c1.origin().digest(), c2.origin().digest());
    for (a, b) in c1.hops().iter().zip(c2.hops()) {
        assert_eq!(a.encode_vec(), b.encode_vec());
        assert_eq!(a.digest(), b.digest());
    }
    assert_eq!(c1.fact_head(), c2.fact_head());
    assert_eq!(c1.chain_head(), c2.chain_head());
    assert_eq!(c1.anchor(), c2.anchor());

    let v1 = verify_relayed(abc_presented());
    let v2 = verify_relayed(abc_presented());
    assert_eq!(v1, v2);
    assert_eq!(v1, RelayVerdict::Relayed);
}

#[test]
fn verdict_is_stable_across_repeated_verification() {
    for _ in 0..3 {
        assert_eq!(verify_relayed(shared_fact()), RelayVerdict::ViewFromNowhere);
        assert_eq!(verify_relayed(abc_presented()), RelayVerdict::Relayed);
    }
}

#[test]
fn encoding_of_the_same_inputs_is_byte_identical() {
    let r1 = RelayReceipt::new(
        "r",
        [1u8; 32],
        b"content",
        5,
        PerspectiveFilter::new(vec!["x".to_string()], vec!["y".to_string()]),
        3,
        [2u8; 32],
    );
    let r2 = RelayReceipt::new(
        "r",
        [1u8; 32],
        b"content",
        5,
        PerspectiveFilter::new(vec!["x".to_string()], vec!["y".to_string()]),
        3,
        [2u8; 32],
    );
    assert_eq!(r1.encode_vec(), r2.encode_vec());
    assert_eq!(r1.digest(), r2.digest());

    let o1 = origin();
    let o2 = origin();
    assert_eq!(o1.encode_vec(), o2.encode_vec());
    assert_eq!(o1.digest(), o2.digest());
}
