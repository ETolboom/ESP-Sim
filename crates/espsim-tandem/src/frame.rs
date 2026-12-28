//! Tandem message framing: body encoding, CRC-16, HMAC-SHA1 trailer,
//! fragmentation, and reassembly.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_crypto::{crc16_ccitt_false, hmac_sha1};

pub const TD_PAYLOAD_MAX: usize = 255;
pub const TD_BODY_MAX: usize = 3 + TD_PAYLOAD_MAX + 2;
pub const TD_TRAILER: usize = 24;
pub const TD_CHUNK_DEFAULT: usize = 18;
pub const TD_FRAGMENTS_MAX: usize = 16;
pub const TD_FRAGMENT_MAX: usize = 2 + 512;

/// CRC-16/CCITT-FALSE (init 0xFFFF, poly 0x1021), placed little-endian at the end of a body.
#[inline]
pub fn td_crc16(data: &[u8]) -> u16 {
    crc16_ccitt_false(data)
}

/// How much of a body one notification carries at an ATT MTU (minimum 18 bytes).
pub fn td_chunk_for_mtu(att_mtu: u16) -> usize {
    if att_mtu < 24 {
        return TD_CHUNK_DEFAULT;
    }
    let chunk = usize::from(att_mtu - 3 - 2);
    chunk.min(TD_FRAGMENT_MAX - 2)
}

/// Build a message body: header, cargo, optional signed trailer, and CRC-16.
/// Returns the body length, or `0` if `payload > TD_PAYLOAD_MAX`.
#[allow(clippy::too_many_arguments)]
pub fn td_body_build(
    opcode: u8,
    tx_id: u8,
    cargo: &[u8],
    key: Option<&[u8]>,
    since_reset: u32,
    out: &mut [u8; TD_BODY_MAX],
) -> usize {
    let payload = cargo.len() + if key.is_some() { TD_TRAILER } else { 0 };
    if payload > TD_PAYLOAD_MAX {
        return 0;
    }
    out[0] = opcode;
    out[1] = tx_id;
    out[2] = payload as u8;
    out[3..3 + cargo.len()].copy_from_slice(cargo);
    let mut n = 3 + cargo.len();
    if let Some(k) = key {
        out[n..n + 4].copy_from_slice(&since_reset.to_le_bytes());
        n += 4;
        let mac = hmac_sha1(k, &out[..n]);
        out[n..n + 20].copy_from_slice(&mac);
        n += 20;
    }
    let crc = td_crc16(&out[..n]);
    out[n..n + 2].copy_from_slice(&crc.to_le_bytes());
    n + 2
}

/// Number of fragments needed to carry `body_len` bytes at `chunk` payload bytes each.
pub fn td_fragment_count(body_len: usize, chunk: usize) -> usize {
    let chunk = if chunk == 0 { TD_CHUNK_DEFAULT } else { chunk };
    body_len.div_ceil(chunk).max(1)
}

/// Encode fragment `i` of a body into `out`. Returns its length, or `0` if out of range.
pub fn td_fragment(body: &[u8], tx_id: u8, chunk: usize, i: usize, out: &mut [u8]) -> usize {
    let chunk = if chunk == 0 { TD_CHUNK_DEFAULT } else { chunk };
    let total = td_fragment_count(body.len(), chunk);
    if i >= total {
        return 0;
    }
    let start = i * chunk;
    let len = (body.len() - start).min(chunk);
    out[0] = (total - i - 1) as u8;
    out[1] = tx_id;
    out[2..2 + len].copy_from_slice(&body[start..start + len]);
    2 + len
}

/// A reassembled message referencing a slice inside `TdReassembly::body`.
#[derive(Clone, Copy, Debug)]
pub struct TdMessage<'a> {
    pub opcode: u8,
    pub tx_id: u8,
    pub body: &'a [u8],
    pub payload_offset: usize,
    pub payload_len: usize,
}

impl<'a> TdMessage<'a> {
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.body[self.payload_offset..self.payload_offset + self.payload_len]
    }
}

/// Result of feeding one fragment to [`TdReassembly::add`].
pub enum Reassembly<'a> {
    Incomplete,
    Complete(TdMessage<'a>),
    Invalid,
}

/// Per-characteristic fragment reassembly state.
#[derive(Clone)]
pub struct TdReassembly {
    body: [u8; TD_BODY_MAX],
    len: usize,
    tx_id: u8,
    expected: u8,
    got: u8,
}

impl Default for TdReassembly {
    fn default() -> Self {
        Self::new()
    }
}

impl TdReassembly {
    pub const fn new() -> Self {
        Self {
            body: [0u8; TD_BODY_MAX],
            len: 0,
            tx_id: 0,
            expected: 0,
            got: 0,
        }
    }

    pub fn reset(&mut self) {
        self.len = 0;
        self.expected = 0;
        self.got = 0;
    }

    /// Feed one fragment. Returns `Complete` when length and CRC-16 verify,
    /// `Incomplete` when more fragments remain, or `Invalid` on error.
    pub fn add(&mut self, fragment: &[u8]) -> Reassembly<'_> {
        if fragment.len() < 2 {
            self.reset();
            return Reassembly::Invalid;
        }
        if self.expected == 0 || fragment[1] != self.tx_id {
            self.reset();
            self.tx_id = fragment[1];
            self.expected = (fragment[0] & 0x0f) + 1;
        }
        let add_len = fragment.len() - 2;
        if self.len + add_len > self.body.len() {
            self.reset();
            return Reassembly::Invalid;
        }
        self.body[self.len..self.len + add_len].copy_from_slice(&fragment[2..]);
        self.len += add_len;
        self.got += 1;
        if self.got < self.expected {
            return Reassembly::Incomplete;
        }
        let len = self.len;
        self.reset();
        if len < 5 || len != 3 + usize::from(self.body[2]) + 2 {
            return Reassembly::Invalid;
        }
        let crc = td_crc16(&self.body[..len - 2]);
        let got_crc = u16::from_le_bytes([self.body[len - 2], self.body[len - 1]]);
        if crc != got_crc {
            return Reassembly::Invalid;
        }
        Reassembly::Complete(TdMessage {
            opcode: self.body[0],
            tx_id: self.body[1],
            body: &self.body[..len],
            payload_offset: 3,
            payload_len: usize::from(self.body[2]),
        })
    }
}

/// Verify a signed message's HMAC-SHA1 trailer under `key`.
/// On success, returns `Some(since_reset)`.
pub fn td_signature_ok(msg: &TdMessage<'_>, key: &[u8]) -> Option<u32> {
    if msg.payload_len < TD_TRAILER || key.is_empty() {
        return None;
    }
    let covered = 3 + msg.payload_len - 20;
    let mac = hmac_sha1(key, &msg.body[..covered]);
    let mut diff = 0u8;
    for (a, b) in mac.iter().zip(&msg.body[covered..covered + 20]) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return None;
    }
    let since_reset = u32::from_le_bytes([
        msg.body[covered - 4],
        msg.body[covered - 3],
        msg.body[covered - 2],
        msg.body[covered - 1],
    ]);
    Some(since_reset)
}
