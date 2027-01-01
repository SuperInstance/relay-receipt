//! Stage-2 holds: roundtrip, clean replay, matching signature, matching witness.

mod common;

use common::*;
use relay_receipt::*;

fn key(byte: u8) -> RelayKey {
    RelayKey::from_bytes([byte; 32])
}

#[test]
fn persisted_chain_roundtrips_byte_identical() {
    let chain = abc_chain();
    let bytes = chain.to_bytes();
    let decoded = RelayChain::from_bytes(&bytes).expect("canonical image decodes");
    assert_eq!(decoded.to_bytes(), bytes);
    assert_eq!(decoded.chain_head(), chain.chain_head());
    assert_eq!(decoded.anchor(), chain.anchor());
    assert_eq!(decoded.origin(), chain.origin());
    assert_eq!(decoded.hops(), chain.hops());
}

#[test]
fn clean_anchored_replay_rederives_relayed() {
    let chain = abc_chain();
    let bytes = chain.to_bytes();
    let verdict = replay_anchored(&bytes, &chain.anchor()).expect("clean replay");
    assert_eq!(verdict, RelayVerdict::Relayed);
}

#[test]
fn matching_signature_verifies() {
    let hop = hop_b();
    let sig = sign_record(&key(0xB2), &hop.relayer_id, hop.digest());
    assert_eq!(
        verify_signature(&sig, &key(0xB2), &hop.relayer_id, hop.digest()),
        Ok(())
    );
}

#[test]
fn matching_filter_witness_cross_checks() {
    let hop = hop_b();
    let receipt = FilterWitness::attest("witness-w", &hop, &key(0xD4)).unwrap();
    assert_eq!(receipt.cross_check(&hop, &key(0xD4)), Ok(()));
}

#[test]
fn mismatched_filter_witness_is_refused() {
    let hop = hop_b();
    let other = FilterWitness::attest("witness-w", &hop_c(), &key(0xD4)).unwrap();
    assert_eq!(
        other.cross_check(&hop, &key(0xD4)),
        Err(WitnessFault::HopMismatch)
    );
}

#[test]
fn trailing_bytes_are_refused() {
    let mut bytes = abc_chain().to_bytes();
    bytes.push(0);
    assert_eq!(
        decode_chain(&bytes).unwrap_err(),
        DecodeError::TrailingBytes
    );
}

#[test]
fn pre_registration_hash_is_frozen() {
    let bytes = std::fs::read("PRE-REGISTRATION.md").expect("PRE-REGISTRATION.md");
    let hex = receipt_ledger::digest_hex(&receipt_ledger::payload_sha256(&bytes));
    assert_eq!(
        hex,
        "9f89231d8cbe7e3db0972ecf7f1a61a305b28fb78c98d2b19dbc866a705558b7"
    );
}
