//! Pre-registered stage-2 kills. Thresholds live in PRE-REGISTRATION.md.

mod common;

use common::*;
use relay_receipt::*;

fn key(byte: u8) -> RelayKey {
    RelayKey::from_bytes([byte; 32])
}

#[test]
fn k_tamper_tampered_persisted_chain_is_refused_on_decode() {
    let mut bytes = abc_chain().to_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let err = decode_chain(&bytes).expect_err("tampered image must be refused");
    assert!(
        matches!(
            err,
            DecodeError::HeadMismatch | DecodeError::NonCanonical | DecodeError::UnsoundChain(_)
        ),
        "unexpected decode error: {err}"
    );
}

#[test]
fn k_replay_stored_verdict_differing_from_rederived_is_refused() {
    let chain = abc_chain();
    let bytes = encode_with_verdict_for_test(&chain, RelayVerdict::ViewFromNowhere);
    let err = replay_anchored(&bytes, &chain.anchor()).expect_err("lying stored verdict");
    match err {
        ReplayFault::StoredVerdictMismatch { stored, rederived }
            if *stored == RelayVerdict::ViewFromNowhere && *rederived == RelayVerdict::Relayed => {}
        other => panic!("expected stored-verdict refusal, got {other}"),
    }
}

#[test]
fn k_sig_forged_signature_is_refused() {
    let hop = hop_b();
    let sig = sign_record(&key(0xB2), &hop.relayer_id, hop.digest());
    let err = verify_signature(&sig, &key(0xC3), &hop.relayer_id, hop.digest())
        .expect_err("wrong key must be refused");
    assert_eq!(err, SignatureFault::Forged);
}

#[test]
fn k_nowhere_shared_fact_still_view_from_nowhere() {
    let v = verify_relayed(shared_fact());
    assert_eq!(v, RelayVerdict::ViewFromNowhere);
    assert_ne!(v, RelayVerdict::Relayed);

    let v2 = verify_relayed(PresentedFact::Shared {
        content_digest: abc_chain().fact_head(),
    });
    assert_eq!(v2, RelayVerdict::ViewFromNowhere);
    assert_ne!(v2, RelayVerdict::Relayed);
}

/// Persist with a stored verdict the test chooses. Decode still accepts the
/// image; replay is what refuses a stored verdict that differs.
fn encode_with_verdict_for_test(chain: &RelayChain, stored: RelayVerdict) -> Vec<u8> {
    relay_receipt::persist::encode_with_verdict(chain, stored)
}
