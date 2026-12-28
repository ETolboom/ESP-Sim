//! A recorded CareSens Air session loader (AIRRPL1 / AIRRPL2).
//!
//! TEST EQUIPMENT ONLY.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

pub const AIR_REPLAY_MAGIC: &[u8; 8] = b"AIRRPL1\0";
pub const AIR_REPLAY_MAGIC2: &[u8; 8] = b"AIRRPL2\0";
pub const AIR_REPLAY_EXPECTED: usize = 6;
pub const AIR_REPLAY_HEADER: usize = 26;
pub const AIR_REPLAY_RECORD: usize = 70;
pub const AIR_REPLAY_INFO_MAX: usize = 724;

pub const AIR_EXP_NONE: u8 = 0;
pub const AIR_EXP_NUMBER: u8 = 1;
pub const AIR_EXP_BELOW: u8 = 2;
pub const AIR_EXP_ABOVE: u8 = 3;
pub const AIR_EXP_STATE: u8 = 4;

pub const AIR_CAL_UNKNOWN: u8 = 0;
pub const AIR_CAL_ALLOWED: u8 = 1;
pub const AIR_CAL_NOT_STEADY: u8 = 2;
pub const AIR_CAL_WARM_UP: u8 = 3;
pub const AIR_CAL_NO_READING: u8 = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AirReplayExp {
    pub kind: u8,
    pub value: u16,
    pub trend: i8,
    pub cal: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AirReplayRec {
    pub seq: u32,
    pub t: u32,
    pub temp_c100: u16,
    pub adc: [u16; 30],
}

#[derive(Clone, Copy, Debug)]
pub struct AirReplay<'a> {
    pub data: &'a [u8],
    pub count: u32,
    pub start: u32,
    pub vref: f32,
    pub eapp: f32,
    pub info_len: u16,
    pub info: &'a [u8],
    pub records: &'a [u8],
    pub expected: Option<&'a [u8]>,
}

#[inline]
fn u16_at(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}

#[inline]
fn u32_at(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

#[inline]
fn f32_at(p: &[u8]) -> f32 {
    f32::from_bits(u32_at(p))
}

impl<'a> AirReplay<'a> {
    /// Checks the recording buffer and returns a zero-copy view into it.
    pub fn open(data: &'a [u8]) -> Option<Self> {
        if data.len() < AIR_REPLAY_HEADER {
            return None;
        }
        let magic = &data[..8];
        let v2 = magic == AIR_REPLAY_MAGIC2;
        if !v2 && magic != AIR_REPLAY_MAGIC {
            return None;
        }
        let count = u32_at(&data[8..12]);
        let info_len = u16_at(&data[24..26]);
        if info_len as usize > AIR_REPLAY_INFO_MAX || count == 0 {
            return None;
        }
        let records_bytes = (count as usize).checked_mul(AIR_REPLAY_RECORD)?;
        let expected_bytes = if v2 {
            (count as usize).checked_mul(AIR_REPLAY_EXPECTED)?
        } else {
            0
        };
        let want = AIR_REPLAY_HEADER
            .checked_add(info_len as usize)?
            .checked_add(records_bytes)?
            .checked_add(expected_bytes)?;
        if data.len() != want {
            return None;
        }
        let info_start = AIR_REPLAY_HEADER;
        let rec_start = info_start + info_len as usize;
        let exp_start = rec_start + records_bytes;
        Some(Self {
            data,
            count,
            start: u32_at(&data[12..16]),
            vref: f32_at(&data[16..20]),
            eapp: f32_at(&data[20..24]),
            info_len,
            info: &data[info_start..rec_start],
            records: &data[rec_start..exp_start],
            expected: if v2 { Some(&data[exp_start..]) } else { None },
        })
    }

    /// Record `k` (1..=count).
    pub fn record(&self, k: u32) -> Option<AirReplayRec> {
        if k < 1 || k > self.count {
            return None;
        }
        let off = (k - 1) as usize * AIR_REPLAY_RECORD;
        let p = &self.records[off..off + AIR_REPLAY_RECORD];
        let mut adc = [0u16; 30];
        for (i, slot) in adc.iter_mut().enumerate() {
            *slot = u16_at(&p[10 + 2 * i..12 + 2 * i]);
        }
        Some(AirReplayRec {
            seq: u32_at(&p[0..4]),
            t: u32_at(&p[4..8]),
            temp_c100: u16_at(&p[8..10]),
            adc,
        })
    }

    /// Expected app output for record `k` (AIRRPL2 only).
    pub fn expected(&self, k: u32) -> Option<AirReplayExp> {
        let exp = self.expected?;
        if k < 1 || k > self.count {
            return None;
        }
        let off = (k - 1) as usize * AIR_REPLAY_EXPECTED;
        let p = &exp[off..off + AIR_REPLAY_EXPECTED];
        Some(AirReplayExp {
            kind: p[0],
            value: u16_at(&p[1..3]),
            trend: p[3] as i8,
            cal: p[4],
        })
    }
}

/// Human-readable label for `AIR_CAL_*`.
pub fn air_cal_name(cal: u8) -> &'static str {
    match cal {
        AIR_CAL_ALLOWED => "allowed",
        AIR_CAL_NOT_STEADY => "not now: not steady",
        AIR_CAL_WARM_UP => "not now: warming up",
        AIR_CAL_NO_READING => "not now: no reading",
        _ => "not known",
    }
}
