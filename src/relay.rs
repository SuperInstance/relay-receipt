//! The relay receipt: one hop of the telephone game, with its perspective.

use honest_core::{Digest, Row, Sha256, Sink};
use receipt_ledger::payload_sha256;

use crate::origin::{put_str, VecSink};

/// What a teller emphasized or dropped when retelling a fact — the salience
/// annotation. Drift is informative: it records what this teller cared about.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PerspectiveFilter {
    /// Facts that stood out to the teller and got more words.
    pub emphasized: Vec<String>,
    /// Facts that seemed unimportant and got abbreviated or dropped.
    pub dropped: Vec<String>,
}

impl PerspectiveFilter {
    /// A filter built from its emphasized and dropped labels.
    pub fn new(emphasized: Vec<String>, dropped: Vec<String>) -> Self {
        Self {
            emphasized,
            dropped,
        }
    }

    /// Whether this teller filtered nothing at all (a fully faithful relay).
    pub fn is_empty(&self) -> bool {
        self.emphasized.is_empty() && self.dropped.is_empty()
    }
}

impl PerspectiveFilter {
    fn encode<S: Sink>(&self, out: &mut S) {
        out.put(&(self.emphasized.len() as u32).to_le_bytes());
        for s in &self.emphasized {
            put_str(out, s);
        }
        out.put(&(self.dropped.len() as u32).to_le_bytes());
        for s in &self.dropped {
            put_str(out, s);
        }
    }

    /// Canonical bytes of this filter: emphasized labels, then dropped
    /// labels. The same annotation always produces the same bytes.
    pub fn encode_vec(&self) -> Vec<u8> {
        let mut s = crate::origin::VecSink(Vec::new());
        self.encode(&mut s);
        s.0
    }

    /// SHA-256 of [`PerspectiveFilter::encode_vec`].
    pub fn digest(&self) -> honest_core::Digest {
        receipt_ledger::payload_sha256(&self.encode_vec())
    }
}

/// One relay hop: agent `relayer_id` received a fact, applied a perspective
/// filter, and emitted a new statement. The hop references its predecessor —
/// the origin's digest for the first hop, the previous receipt's digest for
/// every later hop — so the chain A->B->C is bound record to record.
///
/// Canonical encoding (family convention):
///
/// ```text
/// "RRCP1"
/// relayer_id            u32 len || UTF-8 bytes (non-empty)
/// incoming_fact_digest  32 bytes (the fact this hop received)
/// outgoing_fact_digest  32 bytes (the fact this hop emitted)
/// filter                emphasized u32 count || (u32 len || bytes)*
///                       dropped    u32 count || (u32 len || bytes)*
/// edge_trust_weight     u64 LE
/// tick                  u64 LE
/// predecessor_ref       32 bytes (origin digest, or previous receipt digest)
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelayReceipt {
    /// The agent relaying (non-empty).
    pub relayer_id: String,
    /// Digest of the fact this hop received (the predecessor's outgoing
    /// digest, or the origin's content digest for the first hop).
    pub incoming_fact_digest: Digest,
    /// Digest of the fact this hop emitted (the retelling).
    pub outgoing_fact_digest: Digest,
    /// What this teller emphasized or dropped.
    pub perspective_filter: PerspectiveFilter,
    /// Trust weight of the edge this hop crossed; higher is more trusted.
    pub edge_trust_weight: u64,
    /// The tick this relay happened at.
    pub tick: u64,
    /// Digest of the predecessor record: the origin's digest for hop 0, the
    /// previous `RelayReceipt`'s digest for every later hop.
    pub predecessor_ref: Digest,
}

impl RelayReceipt {
    /// A relay receipt: digests the outgoing (retold) content, and records
    /// the incoming fact, the perspective filter, the edge trust, the tick,
    /// and the predecessor reference.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        relayer_id: impl Into<String>,
        incoming_fact_digest: Digest,
        outgoing_content: &[u8],
        tick: u64,
        perspective_filter: PerspectiveFilter,
        edge_trust_weight: u64,
        predecessor_ref: Digest,
    ) -> Self {
        Self {
            relayer_id: relayer_id.into(),
            incoming_fact_digest,
            outgoing_fact_digest: payload_sha256(outgoing_content),
            perspective_filter,
            edge_trust_weight,
            tick,
            predecessor_ref,
        }
    }

    /// This receipt's own digest: SHA-256 of its canonical encoding. The
    /// next hop must reference this digest as its predecessor.
    pub fn digest(&self) -> Digest {
        let mut h = Sha256::new();
        self.encode(&mut h);
        h.finalize()
    }

    /// The canonical row bytes.
    pub fn encode_vec(&self) -> Vec<u8> {
        let mut s = VecSink(Vec::new());
        self.encode(&mut s);
        s.0
    }
}

impl Row for RelayReceipt {
    fn encode<S: Sink>(&self, out: &mut S) {
        out.put(b"RRCP1");
        put_str(out, &self.relayer_id);
        out.put(&self.incoming_fact_digest);
        out.put(&self.outgoing_fact_digest);
        self.perspective_filter.encode(out);
        out.put(&self.edge_trust_weight.to_le_bytes());
        out.put(&self.tick.to_le_bytes());
        out.put(&self.predecessor_ref);
    }
}
