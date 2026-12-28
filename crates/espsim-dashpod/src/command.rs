//! Pod commands inside a decrypted `"S0.0=<len><cmd>,G0.0"` payload.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

pub const DASH_CMD_NACK: u8 = 0x00;
pub const DASH_CMD_SET_UNIQUE_ID: u8 = 0x03;
pub const DASH_CMD_GET_VERSION: u8 = 0x07;
pub const DASH_CMD_CNFG_DELIV_FLAG: u8 = 0x08;
pub const DASH_CMD_GET_STATUS: u8 = 0x0e;
pub const DASH_CMD_SILENCE_ALERTS: u8 = 0x11;
pub const DASH_CMD_PROGRAM_ALERTS: u8 = 0x19;
pub const DASH_CMD_PROGRAM_INSULIN: u8 = 0x1a;
pub const DASH_CMD_DEACTIVATE: u8 = 0x1c;
pub const DASH_CMD_PROGRAM_BEEPS: u8 = 0x1e;
pub const DASH_CMD_STOP_DELIVERY: u8 = 0x1f;

pub fn dash_cmd_name(t: u8) -> &'static str {
    match t {
        DASH_CMD_SET_UNIQUE_ID => "SET_UNIQUE_ID",
        DASH_CMD_GET_VERSION => "GET_VERSION",
        DASH_CMD_CNFG_DELIV_FLAG => "CNFG_DELIV_FLAG",
        DASH_CMD_GET_STATUS => "GET_STATUS",
        DASH_CMD_SILENCE_ALERTS => "SILENCE_ALERTS",
        0x13 => "PROGRAM_BASAL",
        0x16 => "PROGRAM_TEMP_BASAL",
        0x17 => "PROGRAM_BOLUS",
        DASH_CMD_PROGRAM_ALERTS => "PROGRAM_ALERTS",
        DASH_CMD_PROGRAM_INSULIN => "PROGRAM_INSULIN",
        DASH_CMD_DEACTIVATE => "DEACTIVATE",
        DASH_CMD_PROGRAM_BEEPS => "PROGRAM_BEEPS",
        DASH_CMD_STOP_DELIVERY => "STOP_DELIVERY",
        _ => "unknown",
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DashCmd {
    pub cmd_type: u8,
    pub raw_type: u8,
    pub seq: u8,
    pub id: [u8; 4],
    pub status_type: u8,
    pub alert_mask: u8,
    pub table_num: u8,
    pub duration: u8,
    pub pulses: u16,
    pub stop_bolus: bool,
    pub stop_temp_basal: bool,
    pub stop_basal: bool,
    pub unique_id: [u8; 4],
}

pub fn dash_cmd_parse(p: &[u8]) -> Option<DashCmd> {
    if p.len() < 10 || !p.starts_with(b"S0.0=") || !p.ends_with(b",G0.0") {
        return None;
    }
    let l = usize::from(u16::from_be_bytes([p[5], p[6]]));
    let dn = p.len() - 12;
    if l != dn || dn < 9 {
        return None;
    }
    let d = &p[7..7 + dn];
    let mut c = DashCmd::default();
    c.id.copy_from_slice(&d[0..4]);
    let lsf = u16::from_be_bytes([d[4], d[5]]);
    let length = usize::from(lsf & 1023);
    c.seq = ((lsf >> 10) & 0x0f) as u8;
    if length + 8 != dn {
        return None;
    }
    let t = d[6];
    c.raw_type = t;
    let b = &d[7..dn - 2];

    match t {
        DASH_CMD_GET_VERSION => {
            if b.is_empty() || b[0] != 4 {
                return None;
            }
            c.cmd_type = t;
        }
        DASH_CMD_SET_UNIQUE_ID => {
            if b.len() < 5 {
                return None;
            }
            c.unique_id.copy_from_slice(&b[1..5]);
            c.cmd_type = t;
        }
        DASH_CMD_PROGRAM_ALERTS => {
            if b.is_empty() {
                return None;
            }
            let count = usize::from(b[0].wrapping_add(1).wrapping_sub(5)) / 6;
            for i in 0..count {
                let at = 5 + i * 6;
                if b.len() <= at {
                    return None;
                }
                c.alert_mask |= 1u8 << ((b[at] & 0x70) >> 4);
            }
            c.cmd_type = t;
        }
        DASH_CMD_PROGRAM_INSULIN => {
            if b.len() < 13 {
                return None;
            }
            c.table_num = b[5];
            c.duration = b[8];
            c.pulses = u16::from_be_bytes([b[11], b[12]]);
            c.cmd_type = t;
        }
        DASH_CMD_GET_STATUS => {
            if b.len() < 2 {
                return None;
            }
            c.status_type = b[1];
            c.cmd_type = t;
        }
        DASH_CMD_SILENCE_ALERTS => {
            if b.len() < 6 {
                return None;
            }
            c.alert_mask = b[5];
            c.cmd_type = t;
        }
        DASH_CMD_STOP_DELIVERY => {
            if b.len() < 6 {
                return None;
            }
            c.stop_bolus = (b[5] & 4) != 0;
            c.stop_temp_basal = (b[5] & 2) != 0;
            c.stop_basal = (b[5] & 1) != 0;
            c.cmd_type = t;
        }
        DASH_CMD_DEACTIVATE | DASH_CMD_PROGRAM_BEEPS | DASH_CMD_CNFG_DELIV_FLAG => {
            c.cmd_type = t;
        }
        _ => {
            c.cmd_type = DASH_CMD_NACK;
        }
    }
    Some(c)
}

pub fn dash_cmd_response_hardcoded(c: &DashCmd) -> bool {
    match c.cmd_type {
        DASH_CMD_GET_STATUS => !matches!(c.status_type, 0 | 1 | 2 | 3 | 5 | 7),
        DASH_CMD_SILENCE_ALERTS
        | DASH_CMD_PROGRAM_ALERTS
        | DASH_CMD_PROGRAM_INSULIN
        | DASH_CMD_PROGRAM_BEEPS
        | DASH_CMD_STOP_DELIVERY => false,
        _ => true,
    }
}

pub fn dash_cmd_mutates(c: &DashCmd) -> bool {
    matches!(
        c.cmd_type,
        DASH_CMD_SET_UNIQUE_ID
            | DASH_CMD_SILENCE_ALERTS
            | DASH_CMD_PROGRAM_ALERTS
            | DASH_CMD_PROGRAM_INSULIN
            | DASH_CMD_DEACTIVATE
            | DASH_CMD_PROGRAM_BEEPS
            | DASH_CMD_STOP_DELIVERY
    )
}
