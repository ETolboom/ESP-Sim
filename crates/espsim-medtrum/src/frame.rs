//! The Medtrum patch's packet framing: MedtrumKit's `MedtrumBasePacket`
//! encode and decode, including fragmentation and the trailing CRC-8.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::crc8::crc8;

/// Largest request/response body MedtrumKit can carry (`body + 5` fits in u8).
pub const CONTENT_MAX: usize = 250;
/// Reassembled packet buffer size: 4-byte header + payload.
pub const FRAME_MAX: usize = 256;
/// One fragment on the wire: 4-byte header + up to 15 payload + CRC-8.
pub const FRAG_MAX: usize = 20;
/// Enough fragments for the largest packet.
pub const FRAGS_MAX: usize = 32;

const SINGLE_PACKET_MAX: usize = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frag {
    pub data: [u8; FRAG_MAX],
    pub len: usize,
}

impl Default for Frag {
    fn default() -> Self {
        Self {
            data: [0; FRAG_MAX],
            len: 0,
        }
    }
}

impl Frag {
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

#[derive(Debug, Clone)]
pub struct PacketDecoder {
    pub command: u8,
    pub data_size: u8,
    pub sequence: u8,
    pub response_code: u16,
    pub data: [u8; FRAME_MAX],
    pub len: usize,
    pub started: bool,
    pub failed: bool,
}

impl PacketDecoder {
    pub fn new(command: u8) -> Self {
        Self {
            command,
            data_size: 0,
            sequence: 0,
            response_code: 0,
            data: [0; FRAME_MAX],
            len: 0,
            started: false,
            failed: false,
        }
    }

    pub fn decode(&mut self, frag: &[u8]) {
        if !self.started {
            if frag.len() < 7 {
                self.failed = true;
                return;
            }
            if frag[1] != self.command {
                self.failed = true;
            }
            self.started = true;
            self.data_size = frag[0];
            self.sequence = frag[3];
            self.response_code = u16::from_le_bytes([frag[4], frag[5]]);
            let copy_len = frag.len() - 1;
            if copy_len > FRAME_MAX {
                self.len = FRAME_MAX;
                self.failed = true;
            } else {
                self.len = copy_len;
            }
            self.data[..self.len].copy_from_slice(&frag[..self.len]);
            if crc8(&frag[..frag.len() - 1]) != frag[frag.len() - 1] {
                self.failed = true;
            }
            return;
        }

        if frag.len() < 5 {
            self.failed = true;
            return;
        }
        let mut add = frag.len() - 1 - 4;
        if self.len + add > FRAME_MAX {
            add = FRAME_MAX - self.len;
            self.failed = true;
        }
        self.data[self.len..self.len + add].copy_from_slice(&frag[4..4 + add]);
        self.len += add;
        self.sequence = self.sequence.wrapping_add(1);

        if crc8(&frag[..frag.len() - 1]) != frag[frag.len() - 1] {
            self.failed = true;
        }
        if self.sequence != frag[3] {
            self.failed = true;
        }
    }

    pub fn is_complete(&self) -> bool {
        self.len == usize::from(self.data_size)
    }

    pub fn has_enough(&self, minimum: usize) -> bool {
        self.len >= minimum
    }
}

/// Encode a request into fragments. Returns `Some(count)` or `None` if
/// `content` is too long or `frags` is too small.
pub fn encode_request(
    command: u8,
    sequence: u8,
    content: &[u8],
    frags: &mut [Frag],
) -> Option<usize> {
    if content.len() > CONTENT_MAX {
        return None;
    }

    let mut total = [0u8; CONTENT_MAX + 5];
    total[0] = (content.len() + 5) as u8;
    total[1] = command;
    total[2] = sequence;
    total[3] = 0;
    total[4..4 + content.len()].copy_from_slice(content);
    total[4 + content.len()] = crc8(&total[..4 + content.len()]);
    let total_len = 4 + content.len() + 1;

    if total_len - 4 <= SINGLE_PACKET_MAX {
        let f = frags.first_mut()?;
        f.data[..total_len].copy_from_slice(&total[..total_len]);
        f.data[total_len] = 0x00; // single-packet marker
        f.len = total_len + 1;
        return Some(1);
    }

    let mut off = 4usize;
    let mut remaining = total_len - 4;
    let mut count = 0usize;
    let mut pkg_index = 1u8;

    while remaining > SINGLE_PACKET_MAX {
        let f = frags.get_mut(count)?;
        f.data[0] = total[0];
        f.data[1] = command;
        f.data[2] = sequence;
        f.data[3] = pkg_index;
        f.data[4..4 + SINGLE_PACKET_MAX].copy_from_slice(&total[off..off + SINGLE_PACKET_MAX]);
        f.data[4 + SINGLE_PACKET_MAX] = crc8(&f.data[..4 + SINGLE_PACKET_MAX]);
        f.len = 4 + SINGLE_PACKET_MAX + 1;
        count += 1;
        pkg_index = pkg_index.wrapping_add(1);
        off += SINGLE_PACKET_MAX;
        remaining -= SINGLE_PACKET_MAX;
    }

    let f = frags.get_mut(count)?;
    f.data[0] = total[0];
    f.data[1] = command;
    f.data[2] = sequence;
    f.data[3] = pkg_index;
    f.data[4..4 + remaining].copy_from_slice(&total[off..off + remaining]);
    f.data[4 + remaining] = crc8(&f.data[..4 + remaining]);
    f.len = 4 + remaining + 1;
    count += 1;

    Some(count)
}

/// Encode a response into fragments. Returns `Some(count)` or `None` if
/// `payload` exceeds 249 bytes or `frags` is too small.
pub fn encode_response(
    command: u8,
    sequence: u8,
    response_code: u16,
    payload: &[u8],
    frags: &mut [Frag],
) -> Option<usize> {
    if payload.len() > 249 {
        return None;
    }

    let mut buf = [0u8; 6 + 250];
    let buf_len = 6 + payload.len();
    buf[0] = buf_len as u8;
    buf[1] = command;
    buf[2] = sequence;
    buf[3] = 0;
    let rc = response_code.to_le_bytes();
    buf[4] = rc[0];
    buf[5] = rc[1];
    buf[6..6 + payload.len()].copy_from_slice(payload);

    if buf_len - 4 <= SINGLE_PACKET_MAX {
        let f = frags.first_mut()?;
        f.data[..buf_len].copy_from_slice(&buf[..buf_len]);
        f.data[buf_len] = crc8(&buf[..buf_len]);
        f.len = buf_len + 1;
        return Some(1);
    }

    let mut off = 4usize;
    let mut remaining = buf_len - 4;
    let mut count = 0usize;
    let mut pkg_index = 1u8;

    while remaining > SINGLE_PACKET_MAX {
        let f = frags.get_mut(count)?;
        f.data[0] = buf[0];
        f.data[1] = command;
        f.data[2] = sequence;
        f.data[3] = pkg_index;
        f.data[4..4 + SINGLE_PACKET_MAX].copy_from_slice(&buf[off..off + SINGLE_PACKET_MAX]);
        f.data[4 + SINGLE_PACKET_MAX] = crc8(&f.data[..4 + SINGLE_PACKET_MAX]);
        f.len = 4 + SINGLE_PACKET_MAX + 1;
        count += 1;
        pkg_index = pkg_index.wrapping_add(1);
        off += SINGLE_PACKET_MAX;
        remaining -= SINGLE_PACKET_MAX;
    }

    let f = frags.get_mut(count)?;
    f.data[0] = buf[0];
    f.data[1] = command;
    f.data[2] = sequence;
    f.data[3] = pkg_index;
    f.data[4..4 + remaining].copy_from_slice(&buf[off..off + remaining]);
    f.data[4 + remaining] = crc8(&f.data[..4 + remaining]);
    f.len = 4 + remaining + 1;
    count += 1;

    Some(count)
}
