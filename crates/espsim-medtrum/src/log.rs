//! The Medtrum patch's record log (`GET_RECORD`) and recent reads ring.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
#[cfg(feature = "alloc")]
use alloc::vec;

use crate::status::{PatchState, BASAL_ABSOLUTE_TEMP, BASAL_STANDARD};

pub const ALARM_CODE_SUSPENDED: u16 = 4;
pub const AUTO3_CODE_RESUMED: u16 = 1;
pub const BOLUS_CAUSE_DONE: u8 = 0;
pub const BOLUS_CAUSE_STOPPED: u8 = 32;
pub const TIME_SANE_FLOOR: u32 = 189_302_400;

pub const LOG_CAP: usize = 1024;
pub const LOG_SMALL: usize = 64;
pub const READS_CAP: usize = 64;
pub const RECORD_MAX: usize = 12 + 28 + 5;

#[allow(non_snake_case)]
pub mod RecType {
    pub const BOLUS: u8 = 1;
    pub const BASAL: u8 = 2;
    pub const ALARM: u8 = 3;
    pub const TIME_SYNC: u8 = 5;
    pub const AUTO3: u8 = 8;
    pub const TDD: u8 = 9;
}

#[allow(non_snake_case)]
pub mod EndReason {
    pub const SUCCESS: u8 = 0;
    pub const LOW_GLUCOSE: u8 = 1;
    pub const PREDICT_LOW: u8 = 2;
    pub const AUTO: u8 = 3;
    pub const HOURLY_MAX: u8 = 4;
    pub const DAILY_MAX: u8 = 5;
    pub const SUSPEND_MANUAL: u8 = 6;
    pub const OCCLUSION: u8 = 8;
    pub const EXPIRED: u8 = 9;
    pub const EMPTY: u8 = 10;
    pub const PATCH_FAULT: u8 = 11;
    pub const PATCH_FAULT2: u8 = 12;
    pub const BASE_FAULT: u8 = 13;
    pub const BATTERY_OUT: u8 = 15;
    pub const STOP: u8 = 16;
    pub const PAUSE: u8 = 17;
}

pub const fn end_reason_for(state: u8) -> u8 {
    match state {
        PatchState::LOW_BG_SUSPENDED => EndReason::LOW_GLUCOSE,
        PatchState::LOW_BG_SUSPENDED2 => EndReason::PREDICT_LOW,
        PatchState::AUTO_SUSPENDED => EndReason::AUTO,
        PatchState::HOURLY_MAX_SUSPENDED => EndReason::HOURLY_MAX,
        PatchState::DAILY_MAX_SUSPENDED => EndReason::DAILY_MAX,
        PatchState::SUSPENDED => EndReason::SUSPEND_MANUAL,
        PatchState::PAUSED => EndReason::PAUSE,
        PatchState::OCCLUSION => EndReason::OCCLUSION,
        PatchState::EXPIRED => EndReason::EXPIRED,
        PatchState::RESERVOIR_EMPTY => EndReason::EMPTY,
        PatchState::PATCH_FAULT => EndReason::PATCH_FAULT,
        PatchState::PATCH_FAULT2 => EndReason::PATCH_FAULT2,
        PatchState::BASE_FAULT => EndReason::BASE_FAULT,
        PatchState::BATTERY_OUT => EndReason::BATTERY_OUT,
        _ => EndReason::STOP,
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MedtrumRec {
    pub rec_type: u8,
    pub a: u8,
    pub b: u8,
    pub pad: u8,
    pub t0: u32,
    pub t1: u32,
    pub v0: u16,
    pub v1: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MedtrumRead {
    pub patch_time: u32,
    pub index: u16,
    pub patch_id: u16,
    pub response_code: u16,
    pub rec_type: u8,
    pub pad: u8,
}

#[derive(Debug, Clone)]
pub struct MedtrumReads {
    pub count: u16,
    pub next: u16,
    pub total: u32,
    pub entries: [MedtrumRead; READS_CAP],
}

impl Default for MedtrumReads {
    fn default() -> Self {
        Self::new()
    }
}

impl MedtrumReads {
    pub const fn new() -> Self {
        Self {
            count: 0,
            next: 0,
            total: 0,
            entries: [MedtrumRead {
                patch_time: 0,
                index: 0,
                patch_id: 0,
                response_code: 0,
                rec_type: 0,
                pad: 0,
            }; READS_CAP],
        }
    }

    pub fn push(
        &mut self,
        patch_time: u32,
        index: u16,
        patch_id: u16,
        response_code: u16,
        rec_type: u8,
    ) {
        self.entries[usize::from(self.next)] = MedtrumRead {
            patch_time,
            index,
            patch_id,
            response_code,
            rec_type,
            pad: 0,
        };
        self.next = (self.next + 1) % (READS_CAP as u16);
        if usize::from(self.count) < READS_CAP {
            self.count += 1;
        }
        self.total = self.total.wrapping_add(1);
    }

    pub fn get(&self, i: u16) -> Option<&MedtrumRead> {
        if i >= self.count {
            return None;
        }
        let idx = (usize::from(self.next) + READS_CAP - 1 - usize::from(i)) % READS_CAP;
        Some(&self.entries[idx])
    }
}

#[derive(Debug, Clone)]
pub struct MedtrumLog {
    pub patch_id: u16,
    pub first_seq: u16,
    pub count: u16,
    pub head: u16,
    #[cfg(feature = "alloc")]
    ext: Option<Box<[MedtrumRec]>>,
    pub small: [MedtrumRec; LOG_SMALL],
}

impl Default for MedtrumLog {
    fn default() -> Self {
        Self::new()
    }
}

impl MedtrumLog {
    pub const fn new() -> Self {
        Self {
            patch_id: 0,
            first_seq: 0,
            count: 0,
            head: 0,
            #[cfg(feature = "alloc")]
            ext: None,
            small: [MedtrumRec {
                rec_type: 0,
                a: 0,
                b: 0,
                pad: 0,
                t0: 0,
                t1: 0,
                v0: 0,
                v1: 0,
            }; LOG_SMALL],
        }
    }

    pub fn capacity(&self) -> u16 {
        #[cfg(feature = "alloc")]
        if let Some(ext) = &self.ext {
            return ext.len() as u16;
        }
        LOG_SMALL as u16
    }

    fn ring(&self) -> &[MedtrumRec] {
        #[cfg(feature = "alloc")]
        if let Some(ext) = &self.ext {
            return ext;
        }
        &self.small
    }

    fn ring_mut(&mut self) -> &mut [MedtrumRec] {
        #[cfg(feature = "alloc")]
        if let Some(ext) = &mut self.ext {
            return ext;
        }
        &mut self.small
    }

    /// Attach a larger heap-allocated backing ring (e.g. `LOG_CAP = 1024`),
    /// resetting the log contents.
    #[cfg(feature = "alloc")]
    pub fn attach_capacity(&mut self, cap: usize) {
        if cap > 0 {
            self.ext = Some(vec![MedtrumRec::default(); cap].into_boxed_slice());
        } else {
            self.ext = None;
        }
        self.count = 0;
        self.head = 0;
        self.first_seq = 1;
    }

    pub fn append_raw(&mut self, patch_id: u16, rec: MedtrumRec) -> Option<u16> {
        if patch_id == 0 {
            return None;
        }
        if self.patch_id != patch_id {
            self.patch_id = patch_id;
            self.first_seq = 1;
            self.count = 0;
            self.head = 0;
        }
        let cap = usize::from(self.capacity());
        if usize::from(self.count) == cap {
            self.head = ((usize::from(self.head) + 1) % cap) as u16;
            self.first_seq = self.first_seq.wrapping_add(1);
            self.count -= 1;
        }
        let slot = (usize::from(self.head) + usize::from(self.count)) % cap;
        self.ring_mut()[slot] = rec;
        self.count += 1;
        Some(self.first_seq.wrapping_add(self.count - 1))
    }

    pub fn newest(&self, patch_id: u16) -> u16 {
        if self.count == 0 || self.patch_id != patch_id {
            return 0;
        }
        self.first_seq.wrapping_add(self.count - 1)
    }

    pub fn oldest(&self, patch_id: u16) -> u16 {
        if self.newest(patch_id) == 0 {
            0
        } else {
            self.first_seq
        }
    }

    pub fn get(&self, patch_id: u16, seq: u16) -> Option<&MedtrumRec> {
        if self.newest(patch_id) == 0 || seq < self.first_seq || seq - self.first_seq >= self.count {
            return None;
        }
        let cap = usize::from(self.capacity());
        let idx = (usize::from(self.head) + usize::from(seq - self.first_seq)) % cap;
        Some(&self.ring()[idx])
    }

    pub fn restore(&mut self, patch_id: u16, mut first_seq: u16, mut recs: &[MedtrumRec]) {
        let cap = usize::from(self.capacity());
        if recs.len() > cap {
            let drop_n = recs.len() - cap;
            recs = &recs[drop_n..];
            first_seq = first_seq.wrapping_add(drop_n as u16);
        }
        self.patch_id = patch_id;
        self.first_seq = first_seq;
        self.head = 0;
        self.count = recs.len() as u16;
        self.ring_mut()[..recs.len()].copy_from_slice(recs);
    }

    pub fn encode_record(
        &self,
        sn: [u8; 4],
        seq: u16,
        r: &MedtrumRec,
        out: &mut [u8],
    ) -> usize {
        let dlen = match r.rec_type {
            RecType::BOLUS => 28,
            RecType::BASAL | RecType::ALARM | RecType::TIME_SYNC => 16,
            _ => 8,
        };
        let n = 12 + dlen + 5;
        if out.len() < n {
            return 0;
        }
        out[..n].fill(0);
        out[0] = 0xAA;
        out[2] = r.rec_type;
        out[4..8].copy_from_slice(&sn);
        out[8..10].copy_from_slice(&self.patch_id.to_le_bytes());
        out[10..12].copy_from_slice(&seq.to_le_bytes());

        let d = &mut out[12..];
        match r.rec_type {
            RecType::BOLUS => {
                d[0] = r.a;
                d[1] = r.b;
                d[4..8].copy_from_slice(&r.t0.to_le_bytes());
                d[8..10].copy_from_slice(&r.v0.to_le_bytes());
                d[10..12].copy_from_slice(&r.v1.to_le_bytes());
            }
            RecType::BASAL => {
                d[0..4].copy_from_slice(&r.t0.to_le_bytes());
                d[4..8].copy_from_slice(&r.t1.to_le_bytes());
                d[8] = r.a;
                d[9] = r.b;
                d[10..12].copy_from_slice(&r.v0.to_le_bytes());
                d[12..14].copy_from_slice(&r.v1.to_le_bytes());
            }
            RecType::ALARM => {
                d[0..4].copy_from_slice(&r.t0.to_le_bytes());
                d[4..8].copy_from_slice(&r.t1.to_le_bytes());
                d[8..10].copy_from_slice(&r.v0.to_le_bytes());
                d[10..12].copy_from_slice(&0xFFFFu16.to_le_bytes());
                d[12..14].copy_from_slice(&5u16.to_le_bytes());
                d[14..16].copy_from_slice(&34u16.to_le_bytes());
            }
            RecType::TIME_SYNC => {
                d[0..4].copy_from_slice(&r.t0.to_le_bytes());
                d[4..8].copy_from_slice(&r.t1.to_le_bytes());
            }
            RecType::AUTO3 => {
                d[0..2].copy_from_slice(&r.v0.to_le_bytes());
                d[2..4].copy_from_slice(&0xFFFFu16.to_le_bytes());
                d[4..8].copy_from_slice(&r.t1.to_le_bytes());
            }
            _ => {}
        }
        n
    }
}

pub(crate) fn seg_type_for(temp_end: u32, temp_rate: u16, scheduled_rate: u16) -> (u8, u16) {
    if temp_end != 0 {
        (BASAL_ABSOLUTE_TEMP, temp_rate)
    } else {
        (BASAL_STANDARD, scheduled_rate)
    }
}
