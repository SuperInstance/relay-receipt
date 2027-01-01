# relay-receipt

Provenance chains for relayed statements: records how a fact drifted across tellers.

When one agent tells another what a third agent said, most systems record the
last sentence and throw away the telling. The result is a "shared fact" that
looks like it came from nowhere — no origin, no tellers, no perspective — and
nobody can say who cared about what, or what got lost on the way. That is a
view from nowhere, and reality doesn't have one.

`relay-receipt` takes the telephone game as the correct ontology. Agents don't
share state; each is on its own sequence, and the only true sync is the tick.
When B tells C what A said, the relay is a NEW statement whose provenance
chain is A->B->C. The facts that stood out to B get more words; the unimportant
ones get abbreviated. The drift is informative — it records what each teller
cared about — so this crate records it instead of hiding it.

## The pieces

- **`OriginFact`** — the original statement: who said it, the digest of the
  content, the tick.
- **`RelayReceipt`** — one relay hop: the relayer, the incoming and outgoing
  fact digests, the **perspective filter** (what this teller emphasized and
  what they dropped), the trust weight of the edge crossed, the tick — and an
  explicit **predecessor reference**: the origin's digest for the first hop,
  the previous receipt's digest for every later hop. The chain is bound
  record to record.
- **`RelayChain`** — the ordered path from the origin.
  `provenance()` returns the full agent path + per-hop filters + per-edge
  trust. `divergence()` returns, per hop, whether the content digest changed
  and what was emphasized/dropped. The drift is recorded, not hidden.
- **`verify_relayed`** — a presented fact verifies as `Relayed` only when the
  full origin-relay chain is present and every hop references its predecessor.

## The kill

A fact presented as shared/objective with **no** origin-relay chain verifies
`ViewFromNowhere` — never `Relayed`, never accepted. A hop missing its
predecessor reference, a forged origin (an origin that names no agent), a
chain with no root, or a presented fact that isn't the chain's final fact all
verify `BrokenChain`, naming the exact fault. The verdicts map onto the
family's closed vocabulary (`honest-core`): `Relayed` is `ACCEPT`,
`ViewFromNowhere` is `REFUSE-UNCERTIFIED-CLAIM` (a claim that rests on no
certificate, by definition), `BrokenChain` is `REFUSE-INCONSISTENT` with a
certificate naming the hop the break is at.

## Example

```rust
use relay_receipt::{
    verify_relayed, OriginFact, PerspectiveFilter, PresentedFact, RelayChain,
    RelayReceipt, RelayVerdict,
};

// A says it first.
let origin = OriginFact::new("agent-a", b"the river is rising by the mill", 100);

// B tells C: "rising" got more words, "by the mill" got dropped.
let hop_b = RelayReceipt::new(
    "agent-b",
    origin.content_digest,       // the fact B received
    b"the river is rising fast", // B's retelling
    150,
    PerspectiveFilter::new(
        vec!["rising".to_string()],
        vec!["by the mill".to_string()],
    ),
    9,                // trust weight of the A->B edge
    origin.digest(),  // predecessor: the origin record
);

let chain = RelayChain::from_parts(origin, vec![hop_b]).unwrap();
let path = chain.provenance();  // ["agent-a", "agent-b"] + filters + trust
let drift = chain.divergence(); // what changed at each hop, and what B cared about

// C presents the fact with its chain: verified as relayed.
let v = verify_relayed(PresentedFact::Chained {
    origin: Some(chain.origin().clone()),
    hops: chain.hops().to_vec(),
    content_digest: chain.fact_head(),
});
assert_eq!(v, RelayVerdict::Relayed);

// The same words presented as a "shared fact" — no chain — are flagged.
let shared = verify_relayed(PresentedFact::Shared {
    content_digest: chain.fact_head(),
});
assert_eq!(shared, RelayVerdict::ViewFromNowhere);
assert!(!shared.honest_verdict().accepted());
```

## How the chain is bound

Two ways, deliberately. **Structurally**: every hop carries an explicit
`predecessor_ref` naming its predecessor's digest, and verification replays
those bindings hop by hop. **Cryptographically**: `RelayChain::chain_head()`
replays honest-core's domain-separated SHA-256 chain (`"relay-receipt/v1"`)
with the origin's canonical encoding as genesis and every hop row appended —
the family's chain machinery, not a reinvention. `RelayChain::anchor()` exposes
the two trust roots for out-of-band verification. Content digests are
`receipt-ledger`'s `payload_sha256`; encodings are canonical (version tags
`ROFN1`/`RRCP1`, length-prefixed UTF-8, little-endian integers, no floats), so
the same relay always produces the same bytes.

## Stage 2

0.2.0 adds four capabilities. The 0.1.1 types, `verify_relayed`, and the
three verdicts are unchanged.

- **Persistence.** `RelayChain::to_bytes` writes a canonical `RLYCH1` image.
  `RelayChain::from_bytes` and `decode_chain` are strict readers: truncated,
  trailing, non-canonical, or tampered bytes are refused. A successful
  decode re-encodes to the same bytes.
- **Anchored replay.** `replay_anchored` re-walks a persisted image from a
  named `honest_core::Anchor` through honest-core's `Verifier`, then
  re-derives `verify_relayed`. The verdict stored in the image is compared
  and discarded. A stored verdict that differs from the re-derived verdict
  is refused. The stored verdict is never the result.
- **Agent signatures.** `sign_record` / `verify_signature` bind an agent id
  to an origin or hop digest with a keyed commitment (SHA-256 over a
  sub-domain, the key, the agent id, and the record digest). A forged
  commitment, including verification under the wrong key, is refused.
- **Witness cross-check of filters.** A `FilterWitness` attests one hop's
  filter digest under a witness key. `cross_check` recomputes the hop
  digest and the filter digest and refuses a mismatch.

## What this does not do

- It does not judge whether a relay was *faithful*. A witness receipt can
  attest that the recorded filter matches the hop; whether the emphasis was
  warranted remains a trust question.
- Signatures are keyed commitments, not Ed25519 and not public-key
  signatures. They prove key possession and the binding to the named agent
  and record. They do not prove identity against a public key, and they do
  not survive key compromise. Ed25519 stays `[design]`.
- Tick monotonicity, per-edge translation codes, and receipt-ledger
  `Ledger` integration stay `[design]`.
- This crate does not depend on `witness-receipt`. The filter witness is a
  local attestation.

MSRV 1.70, no unsafe, zero dependencies beyond the family's own `honest-core`
and `receipt-ledger`.
