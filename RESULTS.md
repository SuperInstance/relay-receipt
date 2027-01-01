# relay-receipt 0.1.0 — Stage 1 results

Date: 2026-12-30. Toolchains: rustc 1.99.1 (stable) and 1.70.0 (MSRV).
Scope: stage 1 only — origin-centric relay primitive. publish = false at
this run (stage 1 later published as 0.1.0/0.1.1; see the stage-2 section).

## [measured]

### Test counts (all passing)

| Suite | Tests | What it covers |
|---|---|---|
| `tests/relay.rs` | 9 | A->B->C relay verifies Relayed; provenance (agent path + per-hop filters + per-edge trust); divergence (where/how the story drifted); salience drift recorded (B emphasized "rising", dropped "by the mill"); faithful relay without filter; origin-only chain; push binds each hop to its predecessor; verdict mapping; display |
| `tests/negative.rs` | 11 | THE KILL + negative controls (below) |
| `tests/golden.rs` | 2 | pinned chain digests, chain head, anchor, encoding tags/lengths, verdict strings |
| `tests/determinism.rs` | 3 | two builds -> identical bytes/heads/anchors/verdicts; repeated verification stable; encoding byte-identity |
| README doctest | 1 | the README example compiles and passes as a doctest |
| **Total** | **26** | |

Stable (1.99.1): 26/26 pass. 1.70.0: 26/26 pass — the same golden pins hold
on both toolchains (cross-toolchain byte determinism).

### Gates

- `cargo test` (stable 1.99.1): PASS, 26/26 (25 integration + 1 doctest).
- `cargo +1.70.0 test`: PASS, 26/26, zero warnings. Cargo.lock was set aside
  (`/tmp/relay-receipt-lock.bak`, sha256
  `65c091fe257c53922c7d1358aa8262ed6725bee9f8e2dd17e14d62cdf8bb3f13`), the
  1.70 run left it untouched (`cmp`: identical), and the restore is
  byte-identical.
- `cargo clippy --all-targets -- -D warnings`: PASS, 0 warnings.
- `cargo fmt --check`: PASS.
- `#![forbid(unsafe_code)]`: set in `src/lib.rs`.
- MSRV: `rust-version = "1.70"`, edition 2021; verified by the 1.70.0 run.
- Dependencies: `honest-core =0.1.2`, `receipt-ledger =0.1.0` (exact pins —
  the published versions whose tarball APIs were read before coding).
  Transitive: `weight-journal 0.1.2` via receipt-ledger. Zero new third-party
  dependencies. Lock has 4 packages.
- Licenses: LICENSE-MIT + LICENSE-APACHE present; `license = "MIT OR
  Apache-2.0"`.

### Golden pins (A->B->C scenario, `tests/golden.rs`)

Scenario: A said "the river is rising by the mill" (tick 100); B told C
"the river is rising fast" (emphasized "rising", dropped "by the mill", edge
trust 9, tick 150); C told D "the river is rising" (emphasized "rising", edge
trust 7, tick 200).

- origin digest: `c556175ddb9ddb692911d3a912ae2fb43a91327c78ccba7541201949eca93fbe`
- hop B digest: `40ef8b3334f34fe0c2d047cafb32fb24276631610918e4480c18f7b86ec0cc0f`
- hop C digest: `d81eeec3b0f84875a83c51c5faa40223388dde3010fef666b01376f6eee1c4f3`
- fact head (C's statement): `3ee165046c5fa59f24068fc35039c5663a3b97161418a05e090649abaa1dbc15`
- chain head (honest-core chain, domain `relay-receipt/v1`, origin as genesis,
  2 records): `39b088f270dc382c98cfe47e450b8651f0ae2c0600c664ed85f07e5364d2b995`
- anchor genesis sha256: `c556175d…` (= the origin record digest: the anchor's
  genesis root is the plain SHA-256 of the origin's canonical encoding).
- encoding lengths: origin row 56 bytes (`ROFN1`), hop row 161 bytes (`RRCP1`).

### The kill (pre-registered) — result: SOUND, kill NOT triggered

- A "shared fact" presented with no origin/relay chain verifies
  `ViewFromNowhere` in every negative control — including the harshest one,
  where the asserted content digest is exactly a real chain's fact head. It
  NEVER verifies `Relayed` (asserted explicitly, `assert_ne`) and never maps
  to acceptance: `honest_verdict()` = `REFUSE-UNCERTIFIED-CLAIM`.
- Every broken-chain shape verifies `BrokenChain`, never valid, never
  accepted: missing predecessor reference (hop 1), first hop not bound to the
  origin (orphan), forged origin (empty agent), rootless chain (no origin),
  presented fact that is not the chain head, lying incoming fact, nameless
  relayer. All 7 fault classes map to `REFUSE-INCONSISTENT` with a certificate
  (`relay-chain`/`hops`) naming the hop the break is at.
- A properly relayed fact carries its full perspective chain and verifies
  `Relayed` (`ACCEPT`) with provenance and divergence readable.

## What this proves

1. The telephone game is representable as a first-class primitive: a relayed
   fact's provenance (agent path, per-hop salience filters, per-edge trust)
   and its drift (content-digest changes + annotations) are readable data,
   not reconstruction.
2. The anti-pattern is structurally caught: provenance-free "objective" facts
   are flagged `ViewFromNowhere` and refused; they can never pass as relayed.
3. Chain integrity is dual-bound: explicit predecessor references (structural)
   and honest-core's domain-separated SHA-256 chain over canonical encodings
   (cryptographic substrate, exposed via `chain_head()`/`anchor()`).
4. Determinism: identical inputs produce identical bytes, digests, anchors
   and verdicts — in-process, across repeated verification, and across
   toolchains (1.70 vs 1.99 goldens identical).
5. Verdicts live in the family's closed vocabulary — no ad-hoc strings.

## What this does NOT prove

1. It does not prove a relay was faithful or accurate — only that provenance
   is present and unbroken. The perspective filter is the teller's own
   annotation; cross-checking emphasis against witnesses is later work.
2. It does not prove resistance to an anchored attacker yet: structural
   verification fully determines the chain (canonical encodings + explicit
   predecessor refs leave no room for an inconsistent hash chain), but
   out-of-band anchor distribution and anchored replay via honest-core's
   `Verifier` are not wired up — stage 1 exposes `anchor()`, stage 2 verifies
   against it.
3. It does not authenticate agents beyond "names someone" — no keys,
   signatures, or identity story.
4. No persistence/decoding of chain images, no concurrent or branching relay
   (one chain, one path), no tick-monotonicity or cadence enforcement.

## Design notes (for reviewers)

- Fact digests are content-based at every stage (`origin.content_digest` flows
  into hop 0's `incoming`; each hop's `outgoing` is the SHA-256 of the retold
  bytes). Receipt records are utterance-based (relayer, tick, filter, trust).
  This is what makes a faithful verbatim relay measurable: identical words ->
  `content_changed == false` while provenance still exists.
- `predecessor_ref` (record binding) and `incoming_fact_digest` (statement
  binding) are deliberately separate checks; a forger must fake both.
- `RelayVerdict::BrokenChain` maps to `Refusal::Inconsistent` (the data
  contradicts the chain's own binding rule); `ViewFromNowhere` maps to
  `Refusal::UncertifiedClaim` (a claim resting on no certificate, by
  definition).
- receipt-ledger is consumed for `payload_sha256` (content digests) and
  `digest_hex` (rendering); its `Ledger`/`Receipt` require `&'static str`
  actors, which does not fit runtime relayer ids, so hop chaining uses
  honest-core's `Chain` directly — the family's chain machinery, not a
  reinvention.

## What stage 2 needs

1. Anchored replay verification: wire honest-core's `Verifier` over
   `chain_head()`/`anchor()`, naming the first bad hop; anchor distribution
   story (out-of-band pinning, golden files).
2. Persistence: canonical image format + decoder for chains (family export
   conventions).
3. Agent authentication: signatures/keys on origin and hops ("forged origin"
   currently means "names no agent").
4. Tick discipline: monotonicity across hops, cadence/attunement checks (the
   tick is the only true sync — enforce it).
5. Cross-checking relays against witnesses (witness-receipt integration):
   does the emphasized/dropped annotation match what independent witnesses
   saw?
6. Per-edge translation codes: learned compression/salience per edge (the edge
   as a learned language), divergence-weighted trust.
7. Integration with receipt-ledger's `Ledger` for the social biography (relay
   hops as receipts in an actor's audit trail), once the `&'static str` issue
   has a story.

## Assumptions

- Crate name `relay-receipt` was verified FREE per the tasking; this machine's
crates.io API probe returned 403 (blocked), so it could not be independently
re-verified here.
- `edge_trust_weight` is an opaque u64 (higher = more trusted); no scale is
assumed until stage 2 defines per-edge translation codes.

# relay-receipt 0.2.0 — Stage 2 results

Date: 2026-12-31. Toolchains: rustc 1.99.1 (stable), 1.70.0 (MSRV), clippy
1.101. The 0.1.1 API and verdicts are unchanged. This run did not publish;
root gated and published 0.2.0 on crates.io (2027-01-01). 0.2.1 is a
prose-hygiene patch; no code change.

Pre-registration hash, frozen before the first stage-2 test and unchanged
after the run:

```text
9f89231d8cbe7e3db0972ecf7f1a61a305b28fb78c98d2b19dbc866a705558b7  PRE-REGISTRATION.md
```

## [measured]

### Test counts

| Suite | Tests |
|---|---|
| `tests/relay.rs` | 9/9 |
| `tests/negative.rs` | 11/11 |
| `tests/golden.rs` | 2/2 |
| `tests/determinism.rs` | 3/3 |
| `tests/stage2.rs` | 7/7 |
| `tests/kills_stage2.rs` | 4/4 |
| README doctest | 1/1 |
| **Total `cargo test`** | **37/37** |

The prior 26/26 stage-1 tests still pass, including the golden pins. Stable
`cargo test` 37/37. `cargo +1.70.0 test --locked` 37/37.
`cargo +1.101 clippy --all-targets -- -D warnings` clean.
`cargo fmt --check` clean.

Sample consumer re-gate: `niche-lineage` 0.1.0, pointed at this 0.2.0 path
instead of the published `=0.1.1` pin, passed 14/14. The published pin
itself was not changed.

### Byte-identical roundtrip

The frozen A->B->C chain persisted with `to_bytes`, decoded with
`from_bytes`, and re-encoded. The second image equalled the first.
Count `1/1`.

### Kill results

| Kill | Measured | Status |
|---|---|---|
| K-tamper: last byte of the persisted image flipped | decode refused 1/1 | HELD |
| K-replay: stored verdict rewritten to `ViewFromNowhere` while the chain re-derives `Relayed` | replay refused 1/1; stored verdict not returned | HELD |
| K-sig: hop signed under key `0xB2`, verified under key `0xC3` | refused 1/1 (`Forged`) | HELD |
| K-nowhere: shared fact with no chain, including a real fact-head digest | `ViewFromNowhere` 2/2; never `Relayed` | HELD |

Existing 0.1.1 kill tests were not edited.

### Additional holds

- Clean anchored replay returned re-derived `Relayed` 1/1.
- Matching signature verified 1/1.
- Matching filter witness cross-checked 1/1.
- Witness receipt for a different hop refused 1/1.
- Trailing byte refused on decode 1/1.

## What stayed [design]

- Ed25519 / public-key signatures. Stage 2 signatures are keyed commitments.
- Tick monotonicity and cadence checks.
- Per-edge translation codes.
- receipt-ledger `Ledger` integration for relay hops.
- A dependency on the `witness-receipt` crate. Filter cross-check is local.

## Honest limits

A keyed commitment proves that the holder of the registered key bound the
named agent id to the record digest. It does not prove public-key identity,
perception, or post-compromise security. Anchored replay trusts the named
anchor; a consistent rewrite that also replaces the out-of-band anchor is
outside this crate. The certificate still does not prove a relay was
faithful.
