//! The "TW" message (CTwiPacket) and its AES-CCM encryption.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_crypto::{ccm_decrypt, ccm_encrypt};

use crate::{
    DashMsg, DASH_MSG_ENCRYPTED, DASH_MSG_ENCRYPTED_SIGNED, DASH_MSG_MAX,
};

#[inline]
fn bit(i: u8) -> u8 {
    1u8 << (7 - i)
}

impl DashMsg {
    pub fn new(msg_type: u8, src: [u8; 4], dst: [u8; 4]) -> Self {
        Self {
            msg_type,
            src,
            dst,
            ..Self::default()
        }
    }

    /// Marshal into `out`. Returns the raw byte length, or `None` if `out` is too small.
    pub fn marshal(&self, out: &mut [u8]) -> Option<usize> {
        let n = 16 + self.payload.len();
        if n > out.len() {
            return None;
        }
        let mut f = 0u8;
        out[0] = b'T';
        out[1] = b'W';
        if (self.version & 4) != 0 {
            f |= bit(0);
        }
        if (self.version & 2) != 0 {
            f |= bit(1);
        }
        if (self.version & 1) != 0 {
            f |= bit(2);
        }
        if self.sas {
            f |= bit(3);
        }
        if self.tfs {
            f |= bit(4);
        }
        if (self.eqos & 4) != 0 {
            f |= bit(5);
        }
        if (self.eqos & 2) != 0 {
            f |= bit(6);
        }
        if (self.eqos & 1) != 0 {
            f |= bit(7);
        }
        out[2] = f;
        // Preserve Go simulator quirk: `f` is intentionally NOT cleared before byte 3.
        if self.ack {
            f |= bit(0);
        }
        if self.priority {
            f |= bit(1);
        }
        if self.last_message {
            f |= bit(2);
        }
        if self.gateway {
            f |= bit(3);
        }
        if (self.msg_type & 8) != 0 {
            f |= bit(4);
        }
        if (self.msg_type & 4) != 0 {
            f |= bit(5);
        }
        if (self.msg_type & 2) != 0 {
            f |= bit(6);
        }
        if (self.msg_type & 1) != 0 {
            f |= bit(7);
        }
        out[3] = f;
        out[4] = self.seq;
        out[5] = self.ack_num;
        let l = if self.encrypted && self.payload.len() >= 8 {
            self.payload.len() - 8
        } else {
            self.payload.len()
        };
        out[6] = (l >> 3) as u8;
        out[7] = (l << 5) as u8;
        out[8..12].copy_from_slice(&self.src);
        out[12..16].copy_from_slice(&self.dst);
        out[16..n].copy_from_slice(&self.payload);
        Some(n)
    }

    pub fn unmarshal(raw: &[u8]) -> Option<Self> {
        if raw.len() < 16 || raw[0] != b'T' || raw[1] != b'W' {
            return None;
        }
        let mut m = Self::default();
        let f2 = raw[2];
        m.sas = (f2 & bit(3)) != 0;
        m.tfs = (f2 & bit(4)) != 0;
        m.version = (if (f2 & bit(0)) != 0 { 4 } else { 0 })
            | (if (f2 & bit(1)) != 0 { 2 } else { 0 })
            | (if (f2 & bit(2)) != 0 { 1 } else { 0 });
        m.eqos = (if (f2 & bit(5)) != 0 { 4 } else { 0 })
            | (if (f2 & bit(6)) != 0 { 2 } else { 0 })
            | (if (f2 & bit(7)) != 0 { 1 } else { 0 });

        let f3 = raw[3];
        m.ack = (f3 & bit(0)) != 0;
        m.priority = (f3 & bit(1)) != 0;
        m.last_message = (f3 & bit(2)) != 0;
        m.gateway = (f3 & bit(3)) != 0;
        m.msg_type = (if (f3 & bit(4)) != 0 { 8 } else { 0 })
            | (if (f3 & bit(5)) != 0 { 4 } else { 0 })
            | (if (f3 & bit(6)) != 0 { 2 } else { 0 })
            | (if (f3 & bit(7)) != 0 { 1 } else { 0 });

        if m.msg_type > DASH_MSG_ENCRYPTED_SIGNED || m.version != 0 {
            return None;
        }
        m.seq = raw[4];
        m.ack_num = raw[5];
        let mut len = (usize::from(raw[6]) << 3) | usize::from(raw[7] >> 5);
        m.header.copy_from_slice(&raw[..16]);
        m.src.copy_from_slice(&raw[8..12]);
        m.dst.copy_from_slice(&raw[12..16]);
        if m.msg_type == DASH_MSG_ENCRYPTED || m.msg_type == DASH_MSG_ENCRYPTED_SIGNED {
            len += 8;
            m.encrypted = true;
        }
        if len > raw.len() - 16 || len > DASH_MSG_MAX {
            return None;
        }
        if m.msg_type == DASH_MSG_ENCRYPTED_SIGNED {
            if raw.len() - 16 - len < 64 {
                return None;
            }
            m.signed = true;
        }
        m.payload.extend_from_slice(&raw[16..16 + len]);
        Some(m)
    }
}

/// The 13-byte AES-CCM nonce for session message number `seq`.
pub fn dash_nonce(prefix: &[u8; 8], seq: u64, pod_receiving: bool) -> [u8; 13] {
    let seq = seq & 549_755_813_887u64; // 39 bits
    let mut nonce = [0u8; 13];
    nonce[..8].copy_from_slice(prefix);
    nonce[8] = (seq >> 32) as u8;
    nonce[9] = (seq >> 24) as u8;
    nonce[10] = (seq >> 16) as u8;
    nonce[11] = (seq >> 8) as u8;
    nonce[12] = seq as u8;
    if pod_receiving {
        nonce[8] &= 127;
    } else {
        nonce[8] |= 128;
    }
    nonce
}

/// Encrypts a marshalled plaintext message in place; grows `raw` length by the 8-byte tag.
pub fn dash_encrypt_raw(
    ck: &[u8; 16],
    prefix: &[u8; 8],
    seq: u64,
    raw: &mut [u8],
    n: usize,
) -> Option<usize> {
    if n < 16 || n + 8 > raw.len() {
        return None;
    }
    let nonce = dash_nonce(prefix, seq, false);
    let mut header = [0u8; 16];
    header.copy_from_slice(&raw[..16]);
    let pt = raw[16..n].to_vec();
    ccm_encrypt(ck, &nonce, &header, &pt, &mut raw[16..n + 8]);
    Some(n + 8)
}

/// Decrypts a received encrypted message in place.
pub fn dash_decrypt_msg(ck: &[u8; 16], prefix: &[u8; 8], seq: u64, m: &mut DashMsg) -> bool {
    if !m.encrypted || m.payload.len() < 8 {
        return false;
    }
    let nonce = dash_nonce(prefix, seq, true);
    let ct = m.payload.clone();
    let Ok(pt_len) = ccm_decrypt(ck, &nonce, &m.header, &ct, &mut m.payload) else {
        return false;
    };
    m.payload.truncate(pt_len);
    m.encrypted = false;
    true
}
