# PRE-REGISTRATION — relay-receipt 0.2.0 stage 2

Frozen before the first stage-2 test run. Kill thresholds in this file are
not re-tuned after measurement. Existing 0.1.1 kills are not re-tuned.

## Scope

Stage 2 adds, without changing the 0.1.1 API or verdicts:

- canonical persistence and strict decode of a `RelayChain`;
- anchored replay that re-derives the verdict and never trusts a stored one;
- agent signatures as keyed commitments binding relayer identity;
- witness cross-checking of perspective filters.

Ed25519, tick monotonicity, per-edge translation codes, and receipt-ledger
`Ledger` integration stay `[design]` unless this file says otherwise. This
file does not claim them.

## Frozen fixture

The existing A->B->C scenario:

- origin agent-a, content `the river is rising by the mill`, tick 100;
- hop agent-b, retelling `the river is rising fast`, emphasized `rising`,
  dropped `by the mill`, trust 9, tick 150;
- hop agent-c, retelling `the river is rising`, emphasized `rising`,
  trust 7, tick 200.

Signature keys are fixed 32-byte fixtures, not generated secrets:

- agent-a: 32 bytes of `0xA1`
- agent-b: 32 bytes of `0xB2`
- agent-c: 32 bytes of `0xC3`
- witness-w: 32 bytes of `0xD4`

## Kill criteria

### K-tamper — a tampered persisted chain is refused on decode

Fixture `tamper-last-byte`: persist the frozen A->B->C chain, then flip the
last byte of the image (the stored chain head).

- Kill HOLDS if decode refuses and the refused count is `1/1`.
- Kill FIRES (detector failed) if the tampered image decodes successfully.
- The threshold is not lowered.

### K-replay — a stored verdict that differs from the re-derived verdict is refused

Fixture `stored-verdict-lie`: persist the frozen chain, whose re-derived
verdict is `Relayed`, then rewrite the stored verdict byte to
`ViewFromNowhere`. Replay against the chain's own anchor.

- Kill HOLDS if replay refuses and the refused count is `1/1`.
- The stored verdict is never returned as the result.
- Kill FIRES if replay accepts the lying stored verdict.
- The threshold is not lowered.

### K-sig — a forged signature is refused

Fixture `wrong-key`: sign hop agent-b under key `0xB2`, then verify that
signature under key `0xC3`.

- Kill HOLDS if verification refuses and the refused count is `1/1`.
- Kill FIRES if the forged verification succeeds.
- The threshold is not lowered.

### K-nowhere — the existing ViewFromNowhere kill still fires

Fixture `shared-fact`: a fact presented with no origin-relay chain,
including the case whose content digest equals a real chain's fact head.

- Kill HOLDS if the verdict is `ViewFromNowhere`, never `Relayed`, and the
  held count is `2/2` across the two existing negative controls.
- Existing kill tests are not edited and not re-tuned.
- Kill FIRES if either control verifies `Relayed`.

## Additional holds (frozen; not re-tuned)

- Byte-identical roundtrip: decode(encode(chain)) re-encodes to the same
  bytes. Count `1/1`.
- Clean anchored replay of the frozen chain returns the re-derived
  `Relayed` verdict. Count `1/1`.
- A witness receipt whose attested filter digest matches the hop's filter
  cross-checks. A witness receipt attesting a different filter is refused.
  Counts `1/1` and `1/1`.
- A signature under the matching key verifies. Count `1/1`.

## What this registration does not claim

- No Ed25519 and no public-key identity. Signatures are keyed commitments.
- No claim that a keyed commitment proves perception or post-compromise
  security.
- No tick-monotonicity enforcement.
- No crates.io publish.
