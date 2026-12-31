//! Golden pins: the A->B->C scenario's digests, chain head, anchor and
//! verdicts, pinned as hex from a prior run. If any encoding changes, these
//! fail.

mod common;

use common::*;
use receipt_ledger::digest_hex;
use relay_receipt::*;

// --- pinned from a prior run (see RESULTS.md) ---
const ORIGIN_DIGEST: &str = "c556175ddb9ddb692911d3a912ae2fb43a91327c78ccba7541201949eca93fbe";
const HOP_B_DIGEST: &str = "40ef8b3334f34fe0c2d047cafb32fb24276631610918e4480c18f7b86ec0cc0f";
const HOP_C_DIGEST: &str = "d81eeec3b0f84875a83c51c5faa40223388dde3010fef666b01376f6eee1c4f3";
const FACT_HEAD: &str = "3ee165046c5fa59f24068fc35039c5663a3b97161418a05e090649abaa1dbc15";
const CHAIN_HEAD: &str = "39b088f270dc382c98cfe47e450b8651f0ae2c0600c664ed85f07e5364d2b995";
const ANCHOR_GENESIS: &str = "c556175ddb9ddb692911d3a912ae2fb43a91327c78ccba7541201949eca93fbe";
const ANCHOR_RECORDS: u64 = 2;
const ORIGIN_ENCODING_LEN: usize = 56;

#[test]
fn golden_chain_digests_are_pinned() {
    let c = abc_chain();
    assert_eq!(digest_hex(&origin().digest()), ORIGIN_DIGEST);
    assert_eq!(digest_hex(&hop_b().digest()), HOP_B_DIGEST);
    assert_eq!(digest_hex(&hop_c().digest()), HOP_C_DIGEST);
    assert_eq!(digest_hex(&c.fact_head()), FACT_HEAD);
    assert_eq!(digest_hex(&c.chain_head()), CHAIN_HEAD);

    let a = c.anchor();
    assert_eq!(digest_hex(&a.genesis_sha256), ANCHOR_GENESIS);
    assert_eq!(a.records, ANCHOR_RECORDS);
    assert_eq!(a.head, c.chain_head());

    assert_eq!(origin().encode_vec().len(), ORIGIN_ENCODING_LEN);
    assert_eq!(&origin().encode_vec()[..5], b"ROFN1");
    assert_eq!(&hop_b().encode_vec()[..5], b"RRCP1");
}

#[test]
fn golden_verdicts_are_pinned() {
    assert_eq!(
        verify_relayed(abc_presented()).to_string(),
        "RELAYED: full origin-relay chain verified"
    );
    assert_eq!(
        verify_relayed(shared_fact()).to_string(),
        "VIEW-FROM-NOWHERE: shared fact with no provenance"
    );
}
