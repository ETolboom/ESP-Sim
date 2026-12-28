//! Tandem pump history log ring buffer and streaming handlers.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec;

use crate::msgs::{HistoryLogRequest, HistoryLogResponse, HistoryLogStatusResponse, TdMsg};
use crate::state::{
    TandemIo, TandemPump, TdAlert, TdNote, TdRequest, TD_HISTORY_RECORD, TD_HISTORY_SAVED,
    TD_HISTORY_STORED,
};

const HISTORY_TEMP_RATE_ACTIVATED: u16 = 2;
const HISTORY_ALERT_ACTIVATED: u16 = 4;
const HISTORY_ALARM_ACTIVATED: u16 = 5;
const HISTORY_MALFUNCTION: u16 = 6;
const HISTORY_PUMPING_SUSPENDED: u16 = 11;
const HISTORY_PUMPING_RESUMED: u16 = 12;
const HISTORY_TIME_CHANGED: u16 = 13;
const HISTORY_DATE_CHANGE: u16 = 14;
const HISTORY_TEMP_RATE_COMPLETED: u16 = 15;
const HISTORY_BOLUS_COMPLETED: u16 = 20;
const HISTORY_ALERT_CLEARED: u16 = 26;
const HISTORY_ALARM_CLEARED: u16 = 28;
const HISTORY_CARTRIDGE_FILLED: u16 = 33;
const HISTORY_BOLUS_ACTIVATED: u16 = 55;
const HISTORY_CANNULA_FILLED: u16 = 61;
const HISTORY_TUBING_FILLED: u16 = 63;
const HISTORY_DAILY_BASAL: u16 = 81;
const HISTORY_CGM_ALERT_ACTIVATED: u16 = 171;
const HISTORY_CGM_ALERT_CLEARED: u16 = 172;
const HISTORY_CONTROL_IQ_PCM_CHANGE: u16 = 230;
const HISTORY_BASAL_DELIVERY: u16 = 279;
const HISTORY_SET_TEMP_RATE_RESPONSE: u16 = 309;

const PAYLOAD: usize = 16;
const FILL_COMPLETED: u32 = 3;

#[inline]
fn put_u16(dst: &mut [u8], v: u16) {
    dst[..2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u32(dst: &mut [u8], v: u32) {
    dst[..4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_f32(dst: &mut [u8], v: f64) {
    dst[..4].copy_from_slice(&(v as f32).to_bits().to_le_bytes());
}

impl TandemPump {
    fn add_history(
        &mut self,
        io: &dyn TandemIo,
        rec_type: u16,
        at_ms: i64,
        payload: &[u8; PAYLOAD],
    ) {
        let stamp = self.pump_time_at(io, at_ms);
        let idx = (self.st.history_next as usize) % TD_HISTORY_SAVED;
        let slot = &mut self.st.history[idx];
        put_u16(&mut slot[0..2], rec_type & 0x0fff);
        put_u32(&mut slot[2..6], stamp);
        slot[6..22].copy_from_slice(payload);
        let saved = *slot;
        if usize::from(self.st.history_count) < TD_HISTORY_SAVED {
            self.st.history_count += 1;
        }
        if let Some(ring) = self.history_ring.as_mut() {
            let cap = self.history_capacity as usize;
            let ridx = (self.st.history_next as usize) % cap;
            ring[ridx] = saved;
            if self.history_kept < self.history_capacity {
                self.history_kept += 1;
            }
        }
        self.st.history_next += 1;
        self.drifted = true;
    }

    pub fn set_history_ring(&mut self, capacity: usize) {
        if capacity < TD_HISTORY_SAVED {
            return;
        }
        let mut ring = vec![[0u8; TD_HISTORY_STORED]; capacity];
        let start = self.st.history_next - u32::from(self.st.history_count);
        for seq in start..self.st.history_next {
            ring[(seq as usize) % capacity] = self.st.history[(seq as usize) % TD_HISTORY_SAVED];
        }
        self.history_ring = Some(ring);
        self.history_capacity = capacity as u32;
        self.history_kept = u32::from(self.st.history_count);
    }

    pub fn history_kept_count(&self) -> u32 {
        if self.history_ring.is_some() {
            self.history_kept
        } else {
            u32::from(self.st.history_count)
        }
    }

    fn history_record(&self, sequence: u32, out: &mut [u8; TD_HISTORY_RECORD]) -> bool {
        let kept = self.history_kept_count();
        if sequence >= self.st.history_next || sequence < self.st.history_next - kept {
            return false;
        }
        let slot = if let Some(ring) = self.history_ring.as_ref() {
            &ring[(sequence as usize) % (self.history_capacity as usize)]
        } else {
            &self.st.history[(sequence as usize) % TD_HISTORY_SAVED]
        };
        out[0..6].copy_from_slice(&slot[0..6]);
        put_u32(&mut out[6..10], sequence);
        out[10..26].copy_from_slice(&slot[6..22]);
        true
    }

    pub fn history_bolus_activated(&mut self, io: &dyn TandemIo, bolus_id: u32, units: f64) {
        let mut r = [0u8; PAYLOAD];
        put_u16(&mut r[0..2], bolus_id as u16);
        put_f32(&mut r[4..8], self.iob_displayed(io));
        put_f32(&mut r[8..12], units);
        self.add_history(io, HISTORY_BOLUS_ACTIVATED, io.now_ms(), &r);
    }

    pub fn history_bolus_completed(
        &mut self,
        io: &dyn TandemIo,
        bolus_id: u32,
        delivered: f64,
        requested: f64,
        end_reason: u8,
    ) {
        let mut r = [0u8; PAYLOAD];
        put_u16(&mut r[0..2], u16::from(end_reason));
        put_u16(&mut r[2..4], bolus_id as u16);
        put_f32(&mut r[4..8], self.iob_displayed(io));
        put_f32(&mut r[8..12], delivered);
        put_f32(&mut r[12..16], requested);
        self.add_history(io, HISTORY_BOLUS_COMPLETED, io.now_ms(), &r);
    }

    pub fn history_temp_rate_activated(&mut self, io: &dyn TandemIo) {
        let mut r = [0u8; PAYLOAD];
        put_f32(&mut r[0..4], f64::from(self.st.temp_percent));
        put_f32(
            &mut r[4..8],
            crate::state::td_seconds(self.st.temp_end_ms - self.st.temp_start_ms) * 1000.0,
        );
        put_u16(&mut r[10..12], self.st.temp_rate_id);
        self.add_history(io, HISTORY_TEMP_RATE_ACTIVATED, io.now_ms(), &r);
    }

    pub fn history_temp_rate_completed(
        &mut self,
        io: &dyn TandemIo,
        temp_rate_id: u16,
        end_ms: i64,
        at_ms: i64,
    ) {
        let mut r = [0u8; PAYLOAD];
        let left = if end_ms != 0 && end_ms > at_ms {
            (end_ms - at_ms) / 60_000 * 60_000
        } else {
            0
        };
        put_u16(&mut r[2..4], temp_rate_id);
        put_u32(&mut r[4..8], left as u32);
        self.add_history(io, HISTORY_TEMP_RATE_COMPLETED, at_ms, &r);
    }

    pub fn history_set_temp_rate_response(&mut self, io: &dyn TandemIo, temp_rate_id: u16) {
        let mut r = [0u8; PAYLOAD];
        put_u16(&mut r[2..4], temp_rate_id);
        self.add_history(io, HISTORY_SET_TEMP_RATE_RESPONSE, io.now_ms(), &r);
    }

    pub fn history_suspended(&mut self, io: &dyn TandemIo) {
        let mut r = [0u8; PAYLOAD];
        put_u32(&mut r[0..4], 106);
        put_u16(&mut r[4..6], self.st.reservoir as i32 as u16);
        r[6] = 0;
        r[7] = 15;
        self.add_history(io, HISTORY_PUMPING_SUSPENDED, io.now_ms(), &r);
    }

    pub fn history_resumed(&mut self, io: &dyn TandemIo) {
        let mut r = [0u8; PAYLOAD];
        put_u32(&mut r[0..4], 100);
        put_u16(&mut r[4..6], self.st.reservoir as i32 as u16);
        self.add_history(io, HISTORY_PUMPING_RESUMED, io.now_ms(), &r);
    }

    pub fn history_note_activated(&mut self, io: &dyn TandemIo, a: &TdAlert, at_ms: i64) {
        let rec_type = match TdNote::from_u8(a.category) {
            Some(TdNote::Alert) => HISTORY_ALERT_ACTIVATED,
            Some(TdNote::Alarm) => HISTORY_ALARM_ACTIVATED,
            Some(TdNote::CgmAlert) => HISTORY_CGM_ALERT_ACTIVATED,
            Some(TdNote::Malfunction) => HISTORY_MALFUNCTION,
            _ => return,
        };
        let mut r = [0u8; PAYLOAD];
        put_u32(&mut r[0..4], u32::from(a.bit));
        if a.category == TdNote::Malfunction as u8 {
            put_u32(&mut r[4..8], a.fault_id);
        }
        self.add_history(io, rec_type, at_ms, &r);
    }

    pub fn history_note_cleared(&mut self, io: &dyn TandemIo, a: &TdAlert, at_ms: i64) {
        let rec_type = match TdNote::from_u8(a.category) {
            Some(TdNote::Alert) => HISTORY_ALERT_CLEARED,
            Some(TdNote::Alarm) => HISTORY_ALARM_CLEARED,
            Some(TdNote::CgmAlert) => HISTORY_CGM_ALERT_CLEARED,
            _ => return,
        };
        let mut r = [0u8; PAYLOAD];
        put_u32(&mut r[0..4], u32::from(a.bit));
        self.add_history(io, rec_type, at_ms, &r);
    }

    pub fn history_clock_set(&mut self, io: &dyn TandemIo, prior: u32, after: u32) {
        let rtc = self.time_since_reset(io);
        if prior % 86400 != after % 86400 {
            let mut r = [0u8; PAYLOAD];
            put_u32(&mut r[0..4], (prior % 86400) * 1000);
            put_u32(&mut r[4..8], (after % 86400) * 1000);
            put_u32(&mut r[8..12], rtc);
            self.add_history(io, HISTORY_TIME_CHANGED, io.now_ms(), &r);
        }
        if prior / 86400 != after / 86400 {
            let mut r = [0u8; PAYLOAD];
            put_u32(&mut r[0..4], prior / 86400);
            put_u32(&mut r[4..8], after / 86400);
            put_u32(&mut r[8..12], rtc);
            self.add_history(io, HISTORY_DATE_CHANGE, io.now_ms(), &r);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn history_basal_delivery(
        &mut self,
        io: &dyn TandemIo,
        at_ms: i64,
        source: u16,
        rate: u16,
        profile_rate: u16,
        algorithm_rate: u16,
        temp_rate: u16,
    ) {
        let mut r = [0u8; PAYLOAD];
        put_u16(&mut r[0..2], source);
        put_u16(&mut r[4..6], rate);
        put_u16(&mut r[6..8], profile_rate);
        put_u16(&mut r[8..10], algorithm_rate);
        put_u16(&mut r[10..12], temp_rate);
        self.add_history(io, HISTORY_BASAL_DELIVERY, at_ms, &r);
    }

    pub fn history_daily_basal(
        &mut self,
        io: &dyn TandemIo,
        at_ms: i64,
        daily_total: f64,
        last_rate: f64,
    ) {
        let mut r = [0u8; PAYLOAD];
        put_f32(&mut r[0..4], daily_total);
        put_f32(&mut r[4..8], last_rate);
        put_f32(&mut r[8..12], self.iob_displayed(io));
        r[13] = self.st.battery;
        put_u16(&mut r[14..16], 3900);
        self.add_history(io, HISTORY_DAILY_BASAL, at_ms, &r);
    }

    pub fn history_pcm_change(
        &mut self,
        io: &dyn TandemIo,
        at_ms: i64,
        pcm: u8,
        previous: u8,
        suspended: bool,
        closed_loop: bool,
    ) {
        let mut r = [0u8; PAYLOAD];
        r[0] = pcm;
        r[1] = previous;
        r[2] = u8::from(suspended);
        r[3] = 1;
        r[4] = 1;
        r[5] = u8::from(closed_loop);
        r[6] = 1;
        self.add_history(io, HISTORY_CONTROL_IQ_PCM_CHANGE, at_ms, &r);
    }

    pub fn history_cartridge_filled(&mut self, io: &dyn TandemIo, units: f64) {
        let mut r = [0u8; PAYLOAD];
        put_u32(&mut r[0..4], libm::round(units) as i32 as u32);
        put_f32(&mut r[4..8], units);
        self.add_history(io, HISTORY_CARTRIDGE_FILLED, io.now_ms(), &r);
    }

    pub fn history_tubing_filled(&mut self, io: &dyn TandemIo, units: f64) {
        let mut r = [0u8; PAYLOAD];
        put_f32(&mut r[0..4], units);
        put_u32(&mut r[4..8], FILL_COMPLETED);
        self.add_history(io, HISTORY_TUBING_FILLED, io.now_ms(), &r);
    }

    pub fn history_cannula_filled(&mut self, io: &dyn TandemIo, units: f64) {
        let mut r = [0u8; PAYLOAD];
        put_f32(&mut r[0..4], units);
        put_u32(&mut r[4..8], FILL_COMPLETED);
        self.add_history(io, HISTORY_CANNULA_FILLED, io.now_ms(), &r);
    }

    pub fn dispatch_history(&mut self, io: &mut dyn TandemIo, rq: &TdRequest<'_>) -> Option<bool> {
        match rq.id {
            TdMsg::HistoryLogStatusRequest => {
                if !self.authenticated {
                    return Some(false);
                }
                let n = self.history_kept_count();
                let resp = HistoryLogStatusResponse {
                    num_entries: n,
                    first_sequence_num: if n != 0 { self.st.history_next - n } else { 0 },
                    last_sequence_num: if n != 0 { self.st.history_next - 1 } else { 0 },
                };
                let mut cargo = [0u8; HistoryLogStatusResponse::SIZE];
                let len = resp.encode(&mut cargo);
                self.reply(io, rq, TdMsg::HistoryLogStatusResponse, &cargo[..len]);
                Some(true)
            }
            TdMsg::HistoryLogRequest => {
                if !self.authenticated {
                    return Some(false);
                }
                let Some(m) = HistoryLogRequest::parse(rq.cargo) else {
                    return Some(true);
                };
                let count = if m.number_of_logs != 0 {
                    u32::from(m.number_of_logs as u8)
                } else {
                    1
                };
                let last = m.start_log;
                let first = if last >= count { last - count + 1 } else { 1 };
                self.history_streams = self.history_streams.wrapping_add(1);
                let mut stream_id = self.history_streams as u8;
                if stream_id == 0 {
                    self.history_streams = self.history_streams.wrapping_add(1);
                    stream_id = self.history_streams as u8;
                }
                let resp = HistoryLogResponse {
                    status: 0,
                    stream_id: stream_id as i8,
                };
                let mut r_cargo = [0u8; HistoryLogResponse::SIZE];
                let r_len = resp.encode(&mut r_cargo);
                self.reply(io, rq, TdMsg::HistoryLogResponse, &r_cargo[..r_len]);
                let mut seq = last;
                while seq >= first && seq > 0 {
                    let mut cargo = [0u8; 2 + TD_HISTORY_RECORD];
                    cargo[0] = 1;
                    cargo[1] = stream_id;
                    let mut rec = [0u8; TD_HISTORY_RECORD];
                    if self.history_record(seq, &mut rec) {
                        cargo[2..].copy_from_slice(&rec);
                        self.send(io, TdMsg::HistoryLogStreamResponse, rq.tx_id, &cargo);
                    }
                    seq -= 1;
                }
                Some(true)
            }
            _ => None,
        }
    }
}
