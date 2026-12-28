//! Medtrum base serial parsing, model derivation, advertisement byte reversal,
//! and valid serial generation.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::crypto::{simple_crypt, simple_decrypt};

fn hexval(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse an 8-hex-digit serial string (e.g. `"4A12D828"`) into 4 bytes.
pub fn serial_parse(hex: &str) -> Option<[u8; 4]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 8 {
        return None;
    }
    let mut sn = [0u8; 4];
    for i in 0..4 {
        let hi = hexval(bytes[2 * i])?;
        let lo = hexval(bytes[2 * i + 1])?;
        sn[i] = (hi << 4) | lo;
    }
    Some(sn)
}

/// Derive the Medtrum model string from a 4-byte serial, matching the app.
pub fn serial_model(sn: [u8; 4]) -> &'static str {
    let word = u32::from_be_bytes(sn);
    let typ = simple_decrypt(word);
    match typ {
        126_000_000..127_000_000 => "MD0201",
        127_000_000..128_000_000 => "MD5201",
        128_000_000..129_000_000 => "MD8201",
        130_000_000..131_000_000 => "MD0202",
        131_000_000..132_000_000 => "MD5202",
        148_000_000..149_000_000 => "MD8301",
        _ => "INVALID",
    }
}

pub fn serial_valid(sn: [u8; 4]) -> bool {
    serial_model(sn) != "INVALID"
}

/// Reverse the 4-byte typed serial into BLE advertisement order.
pub const fn serial_advert_bytes(sn: [u8; 4]) -> [u8; 4] {
    [sn[3], sn[2], sn[1], sn[0]]
}

/// Generate a different valid serial in the same model class as `current`.
pub fn serial_generate(seed: u32, current: [u8; 4]) -> Option<[u8; 4]> {
    if !serial_valid(current) {
        return None;
    }
    let word = u32::from_be_bytes(current);
    let typ = simple_decrypt(word);
    let base = typ - typ % 1_000_000;
    let mut want = base + seed % 1_000_000;
    if want == typ {
        want = base + (want - base + 1) % 1_000_000;
    }
    let out = simple_crypt(want).to_be_bytes();
    if out != current && serial_model(out) == serial_model(current) {
        Some(out)
    } else {
        None
    }
}
