//! Request reassembly from the phone's BLE writes.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::crc8::{crc8, CRC8_TABLE};
use crate::frame::CONTENT_MAX;

fn crc8_two(a: &[u8], b: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &x in a {
        crc = CRC8_TABLE[usize::from(x ^ crc)];
    }
    for &x in b {
        crc = CRC8_TABLE[usize::from(x ^ crc)];
    }
    crc
}

#[derive(Debug, Clone)]
pub struct RequestAssembler {
    pub command: u8,
    pub sequence: u8,
    pub content: [u8; CONTENT_MAX],
    pub content_len: usize,
    buf: [u8; CONTENT_MAX + 1],
    len: usize,
    active: bool,
}

impl Default for RequestAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestAssembler {
    pub const fn new() -> Self {
        Self {
            command: 0,
            sequence: 0,
            content: [0; CONTENT_MAX],
            content_len: 0,
            buf: [0; CONTENT_MAX + 1],
            len: 0,
            active: false,
        }
    }

    pub fn content(&self) -> &[u8] {
        &self.content[..self.content_len]
    }

    /// Feed one fragment. Returns `true` once a complete valid request is
    /// assembled.
    pub fn feed(&mut self, frag: &[u8]) -> bool {
        if frag.len() < 5 {
            return false;
        }
        let size = frag[0];
        let pkg = frag[3];

        if pkg == 0 {
            if frag.len() < 6 || frag.len() != usize::from(size) + 1 || frag[frag.len() - 1] != 0 {
                return false;
            }
            if crc8(&frag[..frag.len() - 2]) != frag[frag.len() - 2] {
                return false;
            }
            let clen = frag.len() - 6;
            if clen > CONTENT_MAX {
                return false;
            }
            self.content[..clen].copy_from_slice(&frag[4..4 + clen]);
            self.content_len = clen;
            self.command = frag[1];
            self.sequence = frag[2];
            return true;
        }

        if crc8(&frag[..frag.len() - 1]) != frag[frag.len() - 1] {
            self.active = false;
            return false;
        }
        if pkg == 1 {
            self.active = true;
            self.command = frag[1];
            self.sequence = frag[2];
            self.len = 0;
        } else if !self.active || self.command != frag[1] || self.sequence != frag[2] {
            return false;
        }

        let chunk = frag.len() - 5;
        if self.len + chunk > self.buf.len() {
            self.active = false;
            return false;
        }
        self.buf[self.len..self.len + chunk].copy_from_slice(&frag[4..4 + chunk]);
        self.len += chunk;

        let need = match usize::from(size).checked_sub(4) {
            Some(v) => v,
            None => {
                self.active = false;
                return false;
            }
        };
        if self.len < need {
            return false;
        }
        if self.len != need {
            self.active = false;
            return false;
        }
        if self.len == 0 {
            self.active = false;
            return false;
        }
        let clen = self.len - 1;
        if clen > CONTENT_MAX {
            self.active = false;
            return false;
        }
        let header = [size, self.command, self.sequence, 0];
        if crc8_two(&header, &self.buf[..clen]) != self.buf[clen] {
            self.active = false;
            return false;
        }
        self.content[..clen].copy_from_slice(&self.buf[..clen]);
        self.content_len = clen;
        self.active = false;
        true
    }
}
