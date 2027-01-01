//! Canonical persistence and strict decode of a relay chain.
//!
//! The image is `RLYCH1`: origin row, hop rows, the verdict stored at
//! persist time, the anchor, and the chain head. Decode refuses truncated,
//! trailing, non-canonical, or tampered bytes. A successful decode
//! re-encodes to the same bytes.

use honest_core::{Anchor, Digest};

use crate::chain::{ChainFault, RelayChain};
use crate::origin::OriginFact;
use crate::relay::{PerspectiveFilter, RelayReceipt};
use crate::verify::{verify_relayed, PresentedFact, RelayVerdict};

/// Magic at the start of every persisted chain image.
pub const MAGIC: &[u8; 6] = b"RLYCH1";

/// A decoded chain image. The stored verdict is retained for replay to
/// compare against; it is never trusted as the result.
#[derive(Clone, Debug)]
pub struct PersistedChain {
    /// The decoded, structurally validated chain.
    pub chain: RelayChain,
    /// The verdict written into the image at persist time.
    pub stored_verdict: RelayVerdict,
    /// The anchor written into the image.
    pub anchor: Anchor,
    /// The chain head written into the image.
    pub chain_head: Digest,
}

/// Why decode refused an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The image is shorter than the next field requires.
    Truncated,
    /// Bytes remain after the declared image.
    TrailingBytes,
    /// The magic is not `RLYCH1`.
    BadMagic,
    /// A row tag is not the expected `ROFN1` or `RRCP1`.
    BadTag,
    /// A length-prefixed string is not UTF-8.
    BadUtf8,
    /// A stored verdict or fault tag is not in the closed vocabulary.
    BadVerdict,
    /// Re-encoding the decoded fields did not reproduce the input bytes.
    NonCanonical,
    /// The decoded origin and hops do not form a sound chain.
    UnsoundChain(ChainFault),
    /// The stored chain head or anchor does not match the re-derived chain.
    HeadMismatch,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => f.write_str("persisted chain is truncated"),
            Self::TrailingBytes => f.write_str("persisted chain has trailing bytes"),
            Self::BadMagic => f.write_str("persisted chain magic is not RLYCH1"),
            Self::BadTag => f.write_str("persisted row tag is not canonical"),
            Self::BadUtf8 => f.write_str("persisted string is not UTF-8"),
            Self::BadVerdict => f.write_str("persisted verdict tag is not canonical"),
            Self::NonCanonical => f.write_str("persisted bytes are not the canonical encoding"),
            Self::UnsoundChain(fault) => write!(f, "persisted chain is unsound: {fault}"),
            Self::HeadMismatch => {
                f.write_str("persisted chain head or anchor does not match the re-derived chain")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

/// Persist `chain` with the verdict re-derived from its own fact head.
pub fn encode_chain(chain: &RelayChain) -> Vec<u8> {
    let verdict = verify_relayed(PresentedFact::Chained {
        origin: Some(chain.origin().clone()),
        hops: chain.hops().to_vec(),
        content_digest: chain.fact_head(),
    });
    encode_with_verdict(chain, verdict)
}

/// Persist `chain` with an explicit stored verdict. Replay re-derives the
/// verdict and refuses a stored value that differs; this entry point exists
/// so a caller can write the image, not so a stored verdict can be trusted.
pub fn encode_with_verdict(chain: &RelayChain, stored: RelayVerdict) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    put_row(&mut out, &chain.origin().encode_vec());
    out.extend_from_slice(&(chain.hops().len() as u32).to_le_bytes());
    for hop in chain.hops() {
        put_row(&mut out, &hop.encode_vec());
    }
    put_verdict(&mut out, stored);
    let anchor = chain.anchor();
    out.extend_from_slice(&anchor.genesis_sha256);
    out.extend_from_slice(&anchor.records.to_le_bytes());
    out.extend_from_slice(&anchor.head);
    out.extend_from_slice(&chain.chain_head());
    out
}

/// Strict decode. Refuses non-canonical and tampered bytes.
pub fn decode_chain(bytes: &[u8]) -> Result<PersistedChain, DecodeError> {
    let mut cur = Cursor { bytes, pos: 0 };
    let magic = cur.take(6)?;
    if magic != MAGIC {
        return Err(DecodeError::BadMagic);
    }
    let origin_row = cur.take_row()?;
    let origin = parse_origin(origin_row)?;
    let hop_count = cur.take_u32()? as usize;
    let mut hops = Vec::with_capacity(hop_count);
    let mut i = 0;
    while i < hop_count {
        let row = cur.take_row()?;
        hops.push(parse_hop(row)?);
        i += 1;
    }
    let stored_verdict = take_verdict(&mut cur)?;
    let mut genesis = [0u8; 32];
    genesis.copy_from_slice(cur.take(32)?);
    let records = cur.take_u64()?;
    let mut head = [0u8; 32];
    head.copy_from_slice(cur.take(32)?);
    let mut chain_head = [0u8; 32];
    chain_head.copy_from_slice(cur.take(32)?);
    if cur.pos != bytes.len() {
        return Err(DecodeError::TrailingBytes);
    }

    let chain = RelayChain::from_parts(origin, hops).map_err(DecodeError::UnsoundChain)?;
    let anchor = Anchor {
        genesis_sha256: genesis,
        records,
        head,
    };
    if chain.chain_head() != chain_head || chain.anchor() != anchor {
        return Err(DecodeError::HeadMismatch);
    }

    let persisted = PersistedChain {
        chain,
        stored_verdict,
        anchor,
        chain_head,
    };
    let again = encode_with_verdict(&persisted.chain, persisted.stored_verdict);
    if again != bytes {
        return Err(DecodeError::NonCanonical);
    }
    Ok(persisted)
}

fn put_row(out: &mut Vec<u8>, row: &[u8]) {
    out.extend_from_slice(&(row.len() as u32).to_le_bytes());
    out.extend_from_slice(row);
}

fn put_verdict(out: &mut Vec<u8>, verdict: RelayVerdict) {
    match verdict {
        RelayVerdict::Relayed => out.push(0),
        RelayVerdict::ViewFromNowhere => out.push(1),
        RelayVerdict::BrokenChain { fault } => {
            out.push(2);
            put_fault(out, fault);
        }
    }
}

fn put_fault(out: &mut Vec<u8>, fault: ChainFault) {
    match fault {
        ChainFault::MissingOrigin => out.push(0),
        ChainFault::ForgedOrigin => out.push(1),
        ChainFault::EmptyRelayer { hop } => {
            out.push(2);
            out.extend_from_slice(&(hop as u32).to_le_bytes());
        }
        ChainFault::OrphanFirstHop { hop } => {
            out.push(3);
            out.extend_from_slice(&(hop as u32).to_le_bytes());
        }
        ChainFault::MissingPredecessor { hop } => {
            out.push(4);
            out.extend_from_slice(&(hop as u32).to_le_bytes());
        }
        ChainFault::IncomingMismatch { hop } => {
            out.push(5);
            out.extend_from_slice(&(hop as u32).to_le_bytes());
        }
        ChainFault::HeadMismatch { presented, chain } => {
            out.push(6);
            out.extend_from_slice(&presented);
            out.extend_from_slice(&chain);
        }
    }
}

fn take_verdict(cur: &mut Cursor<'_>) -> Result<RelayVerdict, DecodeError> {
    let tag = cur.take_u8()?;
    match tag {
        0 => Ok(RelayVerdict::Relayed),
        1 => Ok(RelayVerdict::ViewFromNowhere),
        2 => Ok(RelayVerdict::BrokenChain {
            fault: take_fault(cur)?,
        }),
        _ => Err(DecodeError::BadVerdict),
    }
}

fn take_fault(cur: &mut Cursor<'_>) -> Result<ChainFault, DecodeError> {
    let tag = cur.take_u8()?;
    match tag {
        0 => Ok(ChainFault::MissingOrigin),
        1 => Ok(ChainFault::ForgedOrigin),
        2 => Ok(ChainFault::EmptyRelayer {
            hop: cur.take_u32()? as usize,
        }),
        3 => Ok(ChainFault::OrphanFirstHop {
            hop: cur.take_u32()? as usize,
        }),
        4 => Ok(ChainFault::MissingPredecessor {
            hop: cur.take_u32()? as usize,
        }),
        5 => Ok(ChainFault::IncomingMismatch {
            hop: cur.take_u32()? as usize,
        }),
        6 => {
            let mut presented = [0u8; 32];
            presented.copy_from_slice(cur.take(32)?);
            let mut chain = [0u8; 32];
            chain.copy_from_slice(cur.take(32)?);
            Ok(ChainFault::HeadMismatch { presented, chain })
        }
        _ => Err(DecodeError::BadVerdict),
    }
}

fn parse_origin(row: &[u8]) -> Result<OriginFact, DecodeError> {
    let mut cur = Cursor { bytes: row, pos: 0 };
    if cur.take(5)? != b"ROFN1" {
        return Err(DecodeError::BadTag);
    }
    let origin_agent = cur.take_string()?;
    let mut content_digest = [0u8; 32];
    content_digest.copy_from_slice(cur.take(32)?);
    let tick = cur.take_u64()?;
    if cur.pos != row.len() {
        return Err(DecodeError::NonCanonical);
    }
    let origin = OriginFact {
        origin_agent,
        content_digest,
        tick,
    };
    if origin.encode_vec() != row {
        return Err(DecodeError::NonCanonical);
    }
    Ok(origin)
}

fn parse_hop(row: &[u8]) -> Result<RelayReceipt, DecodeError> {
    let mut cur = Cursor { bytes: row, pos: 0 };
    if cur.take(5)? != b"RRCP1" {
        return Err(DecodeError::BadTag);
    }
    let relayer_id = cur.take_string()?;
    let mut incoming = [0u8; 32];
    incoming.copy_from_slice(cur.take(32)?);
    let mut outgoing = [0u8; 32];
    outgoing.copy_from_slice(cur.take(32)?);
    let emphasized = cur.take_string_list()?;
    let dropped = cur.take_string_list()?;
    let edge_trust_weight = cur.take_u64()?;
    let tick = cur.take_u64()?;
    let mut predecessor_ref = [0u8; 32];
    predecessor_ref.copy_from_slice(cur.take(32)?);
    if cur.pos != row.len() {
        return Err(DecodeError::NonCanonical);
    }
    let hop = RelayReceipt {
        relayer_id,
        incoming_fact_digest: incoming,
        outgoing_fact_digest: outgoing,
        perspective_filter: PerspectiveFilter::new(emphasized, dropped),
        edge_trust_weight,
        tick,
        predecessor_ref,
    };
    if hop.encode_vec() != row {
        return Err(DecodeError::NonCanonical);
    }
    Ok(hop)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        if end > self.bytes.len() {
            return Err(DecodeError::Truncated);
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn take_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn take_u32(&mut self) -> Result<u32, DecodeError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn take_u64(&mut self) -> Result<u64, DecodeError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn take_row(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = self.take_u32()? as usize;
        self.take(n)
    }

    fn take_string(&mut self) -> Result<String, DecodeError> {
        let n = self.take_u32()? as usize;
        let raw = self.take(n)?;
        String::from_utf8(raw.to_vec()).map_err(|_| DecodeError::BadUtf8)
    }

    fn take_string_list(&mut self) -> Result<Vec<String>, DecodeError> {
        let n = self.take_u32()? as usize;
        let mut out = Vec::with_capacity(n);
        let mut i = 0;
        while i < n {
            out.push(self.take_string()?);
            i += 1;
        }
        Ok(out)
    }
}
