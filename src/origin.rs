//! The origin: the original statement, before any relay touches it.

use honest_core::{Digest, Row, Sha256, Sink};
use receipt_ledger::payload_sha256;

/// The original statement at the head of a relay chain: who first said it,
/// the digest of what was said, and the tick it was said at.
///
/// Canonical encoding (family convention — version tag, length-prefixed
/// UTF-8, little-endian integers, no floats):
///
/// ```text
/// "ROFN1"
/// origin_agent    u32 len || UTF-8 bytes
/// content_digest  32 bytes
/// tick            u64 LE
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OriginFact {
    /// The agent that first stated the fact (non-empty).
    pub origin_agent: String,
    /// SHA-256 of the original statement's bytes ([`payload_sha256`]).
    pub content_digest: Digest,
    /// The tick the fact was first stated at.
    pub tick: u64,
}

impl OriginFact {
    /// An origin fact: digests the statement bytes and records who said it
    /// and when.
    pub fn new(origin_agent: impl Into<String>, content: &[u8], tick: u64) -> Self {
        Self {
            origin_agent: origin_agent.into(),
            content_digest: payload_sha256(content),
            tick,
        }
    }

    /// The origin's own digest: SHA-256 of its canonical encoding. This is
    /// the digest the first relay hop must reference as its predecessor.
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

impl Row for OriginFact {
    fn encode<S: Sink>(&self, out: &mut S) {
        out.put(b"ROFN1");
        put_str(out, &self.origin_agent);
        out.put(&self.content_digest);
        out.put(&self.tick.to_le_bytes());
    }
}

/// Length-prefixed UTF-8, as every row in the family encodes strings.
pub(crate) fn put_str<S: Sink>(out: &mut S, s: &str) {
    out.put(&(s.len() as u32).to_le_bytes());
    out.put(s.as_bytes());
}

/// A [`Sink`] that collects into a `Vec` (honest-core impls `Sink` for
/// hashers only; this is the family's pattern for materialised rows).
pub(crate) struct VecSink(pub(crate) Vec<u8>);

impl Sink for VecSink {
    fn put(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}
