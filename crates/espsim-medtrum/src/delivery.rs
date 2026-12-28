//! Delivery state, commands, and clock ticking for the Medtrum patch.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::frame::{encode_response, Frag};
use crate::log::{
    end_reason_for, seg_type_for, MedtrumRec, RecType, ALARM_CODE_SUSPENDED, AUTO3_CODE_RESUMED,
    BOLUS_CAUSE_DONE, BOLUS_CAUSE_STOPPED, RECORD_MAX,
};
use crate::session::{cmd, response, MedtrumPatch};
use crate::status::{
    mask, PatchState, ALERT_DAILY, ALERT_HOURLY, BASAL_ABSOLUTE_TEMP, BASAL_PROFILE_MAX,
    BASAL_STANDARD, PRIME_FULL,
};

const BASAL_RESPONSE_LEN: usize = 11;
const ACTIVATE_RESPONSE_LEN: usize = 19;
const PRIME_UNITS_PER_SECOND: u32 = 2;
const BASAL_DELIVERY_MAX: u16 = 0x0fff;

#[derive(Debug, Clone)]
pub struct Delivery {
    pub patch_id: [u8; 4],
    pub patch_time: u32,
    pub patch_start: u32,
    pub timezone_minutes: i32,
    pub last_ms: i64,
    pub scheduled_rate: u16,
    pub temp_rate: u16,
    pub temp_end: u32,
    pub basal_sequence: u16,
    pub bolus_total: u16,
    pub bolus_start: u32,
    pub bolus_active: bool,
    pub was_halted: bool,
    pub storage_sequence: u16,
    pub max_hourly: u16,
    pub max_daily: u16,
    pub alarm_setting: u8,
    pub expiry_timer: u8,
    pub alarm_flags: u16,
    pub seg_open: bool,
    pub seg_type: u8,
    pub seg_rate: u16,
    pub seg_start: u32,
    pub seg_delivered: u32,
    pub basal_profile: [u8; BASAL_PROFILE_MAX],
    pub basal_profile_len: usize,
}

impl Default for Delivery {
    fn default() -> Self {
        Self {
            patch_id: [0; 4],
            patch_time: 0,
            patch_start: 0,
            timezone_minutes: 0,
            last_ms: i64::MIN,
            scheduled_rate: 0,
            temp_rate: 0,
            temp_end: 0,
            basal_sequence: 0,
            bolus_total: 0,
            bolus_start: 0,
            bolus_active: false,
            was_halted: false,
            storage_sequence: 0,
            max_hourly: 0,
            max_daily: 0,
            alarm_setting: 0,
            expiry_timer: 0,
            alarm_flags: 0,
            seg_open: false,
            seg_type: 0,
            seg_rate: 0,
            seg_start: 0,
            seg_delivered: 0,
            basal_profile: [0; BASAL_PROFILE_MAX],
            basal_profile_len: 0,
        }
    }
}

fn rd_u16(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}

fn rd_u32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

fn basal_rate_at(profile: &[u8], minute: u32) -> u16 {
    let Some(&count) = profile.first() else {
        return 0;
    };
    let mut rate = 0u16;
    let mut found = false;
    for i in 0..usize::from(count) {
        let off = 1 + i * 3;
        if off + 3 > profile.len() {
            break;
        }
        let v = u32::from(profile[off])
            | (u32::from(profile[off + 1]) << 8)
            | (u32::from(profile[off + 2]) << 16);
        if (v & 0x0fff) <= minute {
            rate = (v >> 12) as u16;
            found = true;
        }
    }
    if !found && profile.len() >= 4 {
        let v =
            u32::from(profile[1]) | (u32::from(profile[2]) << 8) | (u32::from(profile[3]) << 16);
        rate = (v >> 12) as u16;
    }
    rate
}

fn minute_of_day(patch_time: u32) -> u32 {
    (patch_time / 60) % 1440
}

impl MedtrumPatch {
    pub(crate) fn patch_id16(&self) -> u16 {
        u16::from_le_bytes([self.delivery.patch_id[0], self.delivery.patch_id[1]])
    }

    pub fn log_append(&mut self, rec: MedtrumRec) {
        let id = self.patch_id16();
        if let Some(newest) = self.log.append_raw(id, rec) {
            self.delivery.storage_sequence = newest;
            self.status.storage_sequence = newest;
            self.status.storage_patch_id = id;
        }
    }

    pub fn log_newest(&self) -> u16 {
        self.log.newest(self.patch_id16())
    }

    pub fn log_oldest(&self) -> u16 {
        self.log.oldest(self.patch_id16())
    }

    pub fn log_get(&self, seq: u16) -> Option<&MedtrumRec> {
        self.log.get(self.patch_id16(), seq)
    }

    pub(crate) fn seg_open(&mut self, seg_type: u8, rate: u16, start: u32) {
        self.delivery.seg_open = true;
        self.delivery.seg_type = seg_type;
        self.delivery.seg_rate = rate;
        self.delivery.seg_start = start;
        self.delivery.seg_delivered = 0;
    }

    pub(crate) fn seg_open_current(&mut self, start: u32) {
        let (t, r) = seg_type_for(
            self.delivery.temp_end,
            self.delivery.temp_rate,
            self.delivery.scheduled_rate,
        );
        self.seg_open(t, r, start);
    }

    pub(crate) fn seg_close(&mut self, end: u32, reason: u8) {
        if !self.delivery.seg_open {
            return;
        }
        self.delivery.seg_open = false;
        let rec = MedtrumRec {
            rec_type: RecType::BASAL,
            a: self.delivery.seg_type,
            b: reason,
            pad: 0,
            t0: self.delivery.seg_start,
            t1: end,
            v0: self.delivery.seg_rate,
            v1: self.delivery.seg_delivered.min(0xFFFF) as u16,
        };
        self.log_append(rec);
    }

    pub(crate) fn seg_halt(&mut self, new_state: u8) {
        if PatchState::is_delivery_halted(new_state) {
            self.seg_close(self.delivery.patch_time, end_reason_for(new_state));
        }
    }

    pub(crate) fn seg_resume(&mut self, start: u32) {
        let st = self.status.state;
        if !self.delivery.seg_open && (st == PatchState::ACTIVE || st == PatchState::ACTIVE_ALT) {
            self.seg_open_current(start);
        }
    }

    fn log_bolus(&mut self, cause: u8) {
        let rec = MedtrumRec {
            rec_type: RecType::BOLUS,
            a: self.status.bolus_type & 0x0F,
            b: cause,
            pad: 0,
            t0: self.delivery.bolus_start,
            t1: 0,
            v0: self.delivery.bolus_total,
            v1: self.status.bolus_delivered,
        };
        self.log_append(rec);
    }

    fn log_alarm(&mut self, code: u16) {
        let rec = MedtrumRec {
            rec_type: RecType::ALARM,
            a: 0,
            b: 0,
            pad: 0,
            t0: self
                .delivery
                .patch_time
                .wrapping_sub(self.delivery.patch_start),
            t1: self.delivery.patch_time,
            v0: code,
            v1: 0,
        };
        self.log_append(rec);
    }

    fn log_auto3(&mut self, code: u16) {
        let rec = MedtrumRec {
            rec_type: RecType::AUTO3,
            a: 0,
            b: 0,
            pad: 0,
            t0: 0,
            t1: self.delivery.patch_time,
            v0: code,
            v1: 0,
        };
        self.log_append(rec);
    }

    fn set_clock(&mut self, t: u32) {
        let before = self.delivery.patch_time;
        if self.delivery.seg_open {
            self.delivery.seg_start = self.delivery.seg_start.wrapping_add(t.wrapping_sub(before));
        }
        self.delivery.patch_time = t;
        self.log_append(MedtrumRec {
            rec_type: RecType::TIME_SYNC,
            a: 0,
            b: 0,
            pad: 0,
            t0: before,
            t1: t,
            v0: 0,
            v1: 0,
        });
    }

    fn set_basal_status(&mut self, basal_type: u8, rate: u16) {
        self.status.basal_type = basal_type;
        self.status.basal_rate = rate;
        self.status.basal_sequence = self.delivery.basal_sequence.wrapping_add(1);
        self.status.basal_patch_id = self.patch_id16();
        self.status.basal_start_time = self.delivery.patch_time;
        self.status.basal_delivery = 0;
        self.status.mask |= mask::BASAL;
        self.delivery.basal_sequence = self.status.basal_sequence;
    }

    fn basal_response(&self, out: &mut [u8; ACTIVATE_RESPONSE_LEN]) -> usize {
        out[0] = self.status.basal_type;
        out[1..3].copy_from_slice(&self.status.basal_rate.to_le_bytes());
        out[3..5].copy_from_slice(&self.status.basal_sequence.to_le_bytes());
        out[5..7].copy_from_slice(&self.status.basal_patch_id.to_le_bytes());
        out[7..11].copy_from_slice(&self.status.basal_start_time.to_le_bytes());
        BASAL_RESPONSE_LEN
    }

    fn activate_response(&self, out: &mut [u8; ACTIVATE_RESPONSE_LEN]) -> usize {
        out[0..4].copy_from_slice(&self.delivery.patch_id);
        out[4..8].copy_from_slice(&self.delivery.patch_start.to_le_bytes());
        out[8] = BASAL_STANDARD;
        out[9..11].copy_from_slice(&self.delivery.scheduled_rate.to_le_bytes());
        out[11..13].copy_from_slice(&self.delivery.basal_sequence.to_le_bytes());
        out[13..15].copy_from_slice(&self.patch_id16().to_le_bytes());
        out[15..19].copy_from_slice(&self.delivery.patch_time.to_le_bytes());
        ACTIVATE_RESPONSE_LEN
    }

    /// Handle a delivery command (outside the connect session).
    pub fn command(
        &mut self,
        command: u8,
        sequence: u8,
        content: &[u8],
        frags: &mut [Frag],
    ) -> Option<usize> {
        let mut payload = [0u8; ACTIVATE_RESPONSE_LEN];
        let rc = response::OK;

        match command {
            cmd::GET_TIME => {
                payload[0..4].copy_from_slice(&self.delivery.patch_time.to_le_bytes());
                encode_response(command, sequence, rc, &payload[..4], frags)
            }

            cmd::SET_TIME => {
                if content.len() < 5 {
                    return None;
                }
                self.set_clock(rd_u32(&content[1..5]));
                payload[0] = self.status.state;
                encode_response(command, sequence, rc, &payload[..1], frags)
            }

            cmd::SET_TIME_ZONE => {
                if content.len() < 6 {
                    return None;
                }
                let raw = rd_u16(&content[0..2]);
                self.delivery.timezone_minutes = if raw > 32767 {
                    i32::from(raw) - 65536
                } else {
                    i32::from(raw)
                };
                self.set_clock(rd_u32(&content[2..6]));
                payload[0] = self.status.state;
                encode_response(command, sequence, rc, &payload[..1], frags)
            }

            cmd::PRIME => {
                if self.status.state != PatchState::FILLED {
                    return encode_response(command, sequence, response::BAD_STATE, &[], frags);
                }
                self.status.state = PatchState::PRIMING;
                self.status.prime_progress = 0;
                self.status.mask |= mask::SETUP;
                payload[0] = self.status.state;
                encode_response(command, sequence, rc, &payload[..1], frags)
            }

            cmd::ACTIVATE => {
                if content.len() < 14 {
                    return None;
                }
                self.delivery.expiry_timer = content[2];
                self.delivery.alarm_setting = content[3];
                self.delivery.max_hourly = rd_u16(&content[7..9]);
                self.delivery.max_daily = rd_u16(&content[9..11]);
                let plen = (content.len() - 14).min(BASAL_PROFILE_MAX);
                self.delivery.basal_profile[..plen].copy_from_slice(&content[14..14 + plen]);
                self.delivery.basal_profile_len = plen;
                self.delivery.patch_start = self.delivery.patch_time;
                self.delivery.scheduled_rate = basal_rate_at(
                    &self.delivery.basal_profile[..plen],
                    minute_of_day(self.delivery.patch_time),
                );
                let newest = self.log_newest();
                self.delivery.storage_sequence = newest;
                self.status.state = PatchState::ACTIVE;
                self.status.storage_sequence = newest;
                self.status.storage_patch_id = self.patch_id16();
                self.status.start_time = self.delivery.patch_start;
                self.status.patch_age = 0;
                self.status.mask &= !mask::SETUP;
                self.status.mask |= mask::STORAGE | mask::START_TIME | mask::AGE;
                let sched = self.delivery.scheduled_rate;
                let now = self.delivery.patch_time;
                self.set_basal_status(BASAL_STANDARD, sched);
                self.seg_open(BASAL_STANDARD, sched, now);
                let n = self.activate_response(&mut payload);
                encode_response(command, sequence, rc, &payload[..n], frags)
            }

            cmd::STOP_PATCH => {
                if self.delivery.bolus_active {
                    self.delivery.bolus_active = false;
                    self.log_bolus(BOLUS_CAUSE_STOPPED);
                }
                self.seg_close(self.delivery.patch_time, crate::log::EndReason::STOP);
                payload[0..2].copy_from_slice(&self.delivery.storage_sequence.to_le_bytes());
                payload[2..4].copy_from_slice(&self.patch_id16().to_le_bytes());
                self.status.state = PatchState::STOPPED;
                self.status.mask = 0;
                self.delivery.patch_id = [0; 4];
                self.delivery.temp_end = 0;
                self.delivery.temp_rate = 0;
                self.delivery.bolus_active = false;
                encode_response(command, sequence, rc, &payload[..4], frags)
            }

            cmd::SET_PATCH => {
                if content.len() < 11 {
                    return None;
                }
                self.delivery.alarm_setting = content[0];
                self.delivery.max_hourly = rd_u16(&content[1..3]);
                self.delivery.max_daily = rd_u16(&content[3..5]);
                self.delivery.expiry_timer = content[5];
                payload[0] = self.status.state;
                encode_response(command, sequence, rc, &payload[..1], frags)
            }

            cmd::SET_BASAL_PROFILE => {
                if content.is_empty() {
                    return None;
                }
                let plen = (content.len() - 1).min(BASAL_PROFILE_MAX);
                self.delivery.basal_profile[..plen].copy_from_slice(&content[1..1 + plen]);
                self.delivery.basal_profile_len = plen;
                let sched = basal_rate_at(
                    &self.delivery.basal_profile[..plen],
                    minute_of_day(self.delivery.patch_time),
                );
                self.delivery.scheduled_rate = sched;
                if self.delivery.seg_open && self.delivery.seg_type == BASAL_STANDARD {
                    let now = self.delivery.patch_time;
                    self.seg_close(now, crate::log::EndReason::SUCCESS);
                    self.seg_open(BASAL_STANDARD, sched, now);
                }
                self.set_basal_status(content[0], sched);
                let n = self.basal_response(&mut payload);
                encode_response(command, sequence, rc, &payload[..n], frags)
            }

            cmd::SET_TEMP_BASAL => {
                if content.len() < 5 {
                    return None;
                }
                let now = self.delivery.patch_time;
                self.seg_close(now, crate::log::EndReason::SUCCESS);
                let rate = rd_u16(&content[1..3]);
                let mins = u32::from(rd_u16(&content[3..5]));
                self.delivery.temp_rate = rate;
                self.delivery.temp_end = now.wrapping_add(mins * 60);
                self.set_basal_status(BASAL_ABSOLUTE_TEMP, rate);
                if !PatchState::is_delivery_halted(self.status.state) {
                    self.seg_open(BASAL_ABSOLUTE_TEMP, rate, now);
                }
                let n = self.basal_response(&mut payload);
                encode_response(command, sequence, rc, &payload[..n], frags)
            }

            cmd::CANCEL_TEMP_BASAL => {
                if self.delivery.temp_end != 0 {
                    let now = self.delivery.patch_time;
                    self.seg_close(now, crate::log::EndReason::SUCCESS);
                    if !PatchState::is_delivery_halted(self.status.state) {
                        let sched = self.delivery.scheduled_rate;
                        self.seg_open(BASAL_STANDARD, sched, now);
                    }
                }
                self.delivery.temp_end = 0;
                self.delivery.temp_rate = 0;
                let sched = self.delivery.scheduled_rate;
                self.set_basal_status(BASAL_STANDARD, sched);
                let n = self.basal_response(&mut payload);
                encode_response(command, sequence, rc, &payload[..n], frags)
            }

            cmd::SET_BOLUS => {
                if content.len() < 4 {
                    return None;
                }
                if self.delivery.bolus_active {
                    self.log_bolus(BOLUS_CAUSE_STOPPED);
                }
                self.delivery.bolus_total = rd_u16(&content[1..3]);
                self.delivery.bolus_start = self.delivery.patch_time;
                self.delivery.bolus_active = true;
                self.status.bolus_type = content[0] & 0x7f;
                self.status.bolus_completed = false;
                self.status.bolus_delivered = 0;
                self.status.mask |= mask::NORMAL_BOLUS;
                payload[0] = self.status.state;
                encode_response(command, sequence, rc, &payload[..1], frags)
            }

            cmd::CANCEL_BOLUS => {
                if self.delivery.bolus_active {
                    self.log_bolus(BOLUS_CAUSE_STOPPED);
                }
                self.delivery.bolus_active = false;
                self.status.mask &= !mask::NORMAL_BOLUS;
                payload[0] = self.status.state;
                encode_response(command, sequence, rc, &payload[..1], frags)
            }

            cmd::SUSPEND_PUMP => {
                if self.status.state != PatchState::SUSPENDED {
                    self.seg_close(
                        self.delivery.patch_time,
                        crate::log::EndReason::SUSPEND_MANUAL,
                    );
                    self.log_alarm(ALARM_CODE_SUSPENDED);
                }
                self.status.state = PatchState::SUSPENDED;
                self.status.suspend_time = self.delivery.patch_time;
                self.status.mask |= mask::SUSPEND;
                payload[0] = self.status.state;
                encode_response(command, sequence, rc, &payload[..1], frags)
            }

            cmd::RESUME_PUMP => {
                if PatchState::is_suspended(self.status.state) {
                    self.log_auto3(AUTO3_CODE_RESUMED);
                }
                self.status.state = PatchState::ACTIVE;
                self.status.mask &= !mask::SUSPEND;
                let sched = self.delivery.scheduled_rate;
                self.set_basal_status(BASAL_STANDARD, sched);
                if !self.delivery.seg_open {
                    self.seg_open_current(self.delivery.patch_time);
                }
                payload[0] = self.status.state;
                encode_response(command, sequence, rc, &payload[..1], frags)
            }

            cmd::CLEAR_ALARM => {
                if content.len() >= 2 {
                    let alert = rd_u16(&content[0..2]);
                    if (alert == ALERT_HOURLY
                        && self.status.state == PatchState::HOURLY_MAX_SUSPENDED)
                        || (alert == ALERT_DAILY
                            && self.status.state == PatchState::DAILY_MAX_SUSPENDED)
                    {
                        self.status.state = PatchState::ACTIVE;
                    }
                }
                self.seg_resume(self.delivery.patch_time);
                self.delivery.alarm_flags = 0;
                self.status.alarm_flags = 0;
                self.status.mask &= !mask::ALARM;
                payload[0] = self.status.state;
                encode_response(command, sequence, rc, &payload[..1], frags)
            }

            cmd::GET_RECORD => {
                if content.len() < 4 {
                    return None;
                }
                let index = rd_u16(&content[0..2]);
                let patch = rd_u16(&content[2..4]);
                let rec = if patch == self.log.patch_id {
                    self.log.get(self.patch_id16(), index).copied()
                } else {
                    None
                };
                match rec {
                    None => {
                        self.reads.push(
                            self.delivery.patch_time,
                            index,
                            patch,
                            response::NO_RECORD,
                            0,
                        );
                        encode_response(command, sequence, response::NO_RECORD, &[], frags)
                    }
                    Some(r) => {
                        let mut record = [0u8; RECORD_MAX];
                        let n = self.log.encode_record(self.sn, index, &r, &mut record);
                        self.reads
                            .push(self.delivery.patch_time, index, patch, rc, r.rec_type);
                        encode_response(command, sequence, rc, &record[..n], frags)
                    }
                }
            }

            _ => None,
        }
    }

    fn draw_basal_span(&mut self, from: u32, to: u32, rate: u16) {
        if rate == 0 || to <= from {
            return;
        }
        let pulses = u64::from(to - from) * u64::from(rate) / 3600;
        let mut drawn = u64::from(self.status.basal_delivery);
        let mut clamped = false;
        if pulses > drawn {
            let mut increment = (pulses - drawn) as u32;
            if increment > u32::from(self.status.reservoir) {
                increment = u32::from(self.status.reservoir);
                clamped = true;
            }
            self.status.reservoir -= increment as u16;
            self.delivery.seg_delivered = self.delivery.seg_delivered.wrapping_add(increment);
            drawn += u64::from(increment);
        }
        if drawn > u64::from(BASAL_DELIVERY_MAX) {
            drawn = u64::from(BASAL_DELIVERY_MAX);
            clamped = true;
        }
        self.status.basal_delivery = drawn as u16;

        if clamped || self.status.basal_delivery >= BASAL_DELIVERY_MAX {
            self.status.basal_delivery = 0;
            self.status.basal_start_time = to;
        }
    }

    fn draw_basal(&mut self) {
        let from = self.status.basal_start_time;
        let mut to = self.delivery.patch_time;
        let mut rate = self.delivery.scheduled_rate;
        if self.delivery.temp_end != 0 {
            rate = self.delivery.temp_rate;
            if to > self.delivery.temp_end {
                to = self.delivery.temp_end;
            }
        }
        self.draw_basal_span(from, to, rate);
    }

    /// Advance the patch clock, priming progress, bolus progress, basal draw,
    /// temp basal expiry, and patch age.
    pub fn tick(&mut self, now_ms: i64) {
        if self.delivery.last_ms == i64::MIN {
            self.delivery.last_ms = now_ms;
            return;
        }
        if now_ms <= self.delivery.last_ms {
            return;
        }
        let elapsed = ((now_ms - self.delivery.last_ms) / 1000) as u32;
        self.delivery.last_ms = now_ms;
        if elapsed == 0 {
            return;
        }
        self.delivery.patch_time = self.delivery.patch_time.wrapping_add(elapsed);

        if self.status.state == PatchState::PRIMING {
            let progress = u32::from(self.status.prime_progress)
                + elapsed.saturating_mul(PRIME_UNITS_PER_SECOND);
            if progress >= u32::from(PRIME_FULL) {
                self.status.prime_progress = PRIME_FULL;
                self.status.state = PatchState::PRIMED;
            } else {
                self.status.prime_progress = progress as u8;
            }
            self.status.mask |= mask::SETUP;
        }

        let bolus_was_active = self.delivery.bolus_active;
        if self.delivery.bolus_active {
            let mut pulses = (self
                .delivery
                .patch_time
                .wrapping_sub(self.delivery.bolus_start))
                / 2;
            if pulses >= u32::from(self.delivery.bolus_total) {
                pulses = u32::from(self.delivery.bolus_total);
                self.delivery.bolus_active = false;
                self.status.bolus_completed = true;
            }
            let delivered = pulses as u16;
            let mut increment = delivered.saturating_sub(self.status.bolus_delivered);
            if increment > self.status.reservoir {
                increment = self.status.reservoir;
            }
            self.status.reservoir -= increment;
            self.status.bolus_delivered += increment;
            if self.status.reservoir == 0 && self.delivery.bolus_active {
                self.delivery.bolus_active = false;
            }
        }
        if bolus_was_active && !self.delivery.bolus_active {
            let cause = if self.status.bolus_completed {
                BOLUS_CAUSE_DONE
            } else {
                BOLUS_CAUSE_STOPPED
            };
            self.log_bolus(cause);
        }

        let halted = PatchState::is_delivery_halted(self.status.state);
        if !halted && self.delivery.was_halted {
            self.status.basal_delivery = 0;
            let start = self.delivery.patch_time.wrapping_sub(elapsed);
            self.status.basal_start_time = start;
            self.seg_resume(start);
        }
        self.delivery.was_halted = halted;
        if !halted {
            self.draw_basal();
        }

        if self.delivery.temp_end != 0 && self.delivery.patch_time >= self.delivery.temp_end {
            let ended = self.delivery.temp_end;
            let was_open = self.delivery.seg_open;
            self.seg_close(ended, crate::log::EndReason::SUCCESS);
            self.delivery.temp_end = 0;
            self.delivery.temp_rate = 0;
            let sched = self.delivery.scheduled_rate;
            self.set_basal_status(BASAL_STANDARD, sched);
            self.status.basal_start_time = ended;
            if was_open {
                self.seg_open(BASAL_STANDARD, sched, ended);
            }
            if !halted {
                self.draw_basal_span(ended, self.delivery.patch_time, sched);
            }
        }

        if (self.status.mask & mask::AGE) != 0 {
            self.status.patch_age = self
                .delivery
                .patch_time
                .wrapping_sub(self.delivery.patch_start);
        }
    }

    pub fn set_reservoir(&mut self, pulses: u16) {
        self.status.reservoir = pulses;
        self.status.mask |= mask::RESERVOIR;
    }

    pub fn set_battery(&mut self, raw: u32) {
        self.status.battery = raw;
        self.status.mask |= mask::BATTERY;
    }

    pub fn set_patch_id(&mut self, id: [u8; 4]) {
        self.delivery.patch_id = id;
    }

    pub fn set_alarm(&mut self, flags: u16) {
        self.delivery.alarm_flags = flags;
        self.status.alarm_flags = flags;
        if flags != 0 {
            self.status.mask |= mask::ALARM;
        } else {
            self.status.mask &= !mask::ALARM;
        }
    }

    pub fn set_fault(&mut self, state: u8) {
        self.seg_halt(state);
        self.status.state = state;
        self.seg_resume(self.delivery.patch_time);
    }
}
