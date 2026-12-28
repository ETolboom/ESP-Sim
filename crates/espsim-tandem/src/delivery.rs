//! Tandem pump delivery engine: boluses, temp rates, suspend/resume,
//! five-minute basal cycle, battery drain, alerts, and ticks.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::msgs::TdChr;
use crate::state::{
    td_seconds, TandemIo, TandemPump, TdCycleEvent, TdNote, TD_ALERT_LOW_INSULIN,
    TD_ALERT_LOW_POWER, TD_BASAL_CYCLE_MS, TD_BOLUS_COMPLETED, TD_BOLUS_SOURCE_BLUETOOTH,
    TD_BOLUS_STOPPED, TD_CYCLE_EVENTS_MAX, TD_QE_ALERT, TD_QE_BASAL_CHANGE, TD_QE_BATTERY,
    TD_QE_BOLUS_CHANGE, TD_QE_PUMP_RESUME, TD_QE_PUMP_SUSPEND, TD_QE_REMAINING_INSULIN,
};

const BOLUS_UNITS_PER_SECOND: f64 = 0.05;
const TICK_GAP_MAX_MS: i64 = 3600 * 1000;
const SAVE_EVERY_MS: i64 = 5 * 60 * 1000;

const CYCLE_GROWTH: u8 = 0;
const CYCLE_DAILY_RECORD: u8 = 1;

const SOURCE_SUSPENDED: u16 = 0;
const SOURCE_PROFILE: u16 = 1;
const SOURCE_TEMP: u16 = 2;
const SOURCE_CONTROL_IQ: u16 = 3;

const PCM_NO_CONTROL: u8 = 0;
const PCM_OPEN_LOOP: u8 = 1;
const PCM_CLOSED_LOOP: u8 = 3;

const GROWTH_DELAY_MS: i64 = 10_000;
const DAILY_RECORD_DELAY_MS: i64 = 90_000;
const CYCLE_HOURS: f64 = 5.0 / 60.0;

impl TandemPump {
    pub fn qualifying_event(&self, io: &mut dyn TandemIo, bits: u32) {
        if !self.connected || !self.subscribed[TdChr::QualifyingEvents as usize] {
            return;
        }
        io.notify(TdChr::QualifyingEvents, &bits.to_le_bytes());
    }

    fn use_insulin(&mut self, units: f64) {
        self.st.reservoir -= units;
        if self.st.reservoir < 0.0 {
            self.st.reservoir = 0.0;
        }
        self.drifted = true;
    }

    fn current_pcm(&self) -> u8 {
        if self.st.suspended {
            PCM_NO_CONTROL
        } else if self.st.closed_loop {
            PCM_CLOSED_LOOP
        } else {
            PCM_OPEN_LOOP
        }
    }

    fn pcm_change(&mut self, io: &dyn TandemIo, at_ms: i64, pcm: u8, suspended: bool) {
        let prev = self.cycle.pcm;
        let closed_loop = self.st.closed_loop;
        self.history_pcm_change(io, at_ms, pcm, prev, suspended, closed_loop);
        self.cycle.pcm = pcm;
    }

    fn follow_profile_at(&mut self, io: &dyn TandemIo, at_ms: i64) {
        if self.st.n_profiles == 0 || self.st.profiles[0].n_segments == 0 {
            return;
        }
        let minute = self.pump_minute_at(io, at_ms);
        let seg = Self::idp_segment_in_force(&self.st.profiles[0], minute);
        if seg as i8 != self.cycle.segment {
            self.cycle.segment = seg as i8;
            self.idp_follow(minute);
        }
    }

    fn cycle_event(&mut self, io: &mut dyn TandemIo, at_ms: i64, kind: u8, units: f64) {
        if usize::from(self.cycle.n_events) == TD_CYCLE_EVENTS_MAX {
            self.log_fmt(
                io,
                format_args!(
                    "the basal cycle has {TD_CYCLE_EVENTS_MAX} events waiting: one dropped"
                ),
            );
            return;
        }
        let mut i = usize::from(self.cycle.n_events);
        self.cycle.n_events += 1;
        while i > 0 && self.cycle.events[i - 1].at_ms > at_ms {
            self.cycle.events[i] = self.cycle.events[i - 1];
            i -= 1;
        }
        self.cycle.events[i] = TdCycleEvent { at_ms, units, kind };
    }

    fn write_cycle(&mut self, io: &mut dyn TandemIo, at_ms: i64) {
        self.follow_profile_at(io, at_ms);
        let suspended = self.st.suspended;
        let closed_loop = self.st.closed_loop;
        let profile = self.st.profile_rate;
        if closed_loop && !suspended && self.cycle.pcm != PCM_CLOSED_LOOP {
            self.pcm_change(io, at_ms, PCM_CLOSED_LOOP, suspended);
        }
        let (source, rate) = if suspended {
            (SOURCE_SUSPENDED, 0u16)
        } else if closed_loop {
            (SOURCE_CONTROL_IQ, profile)
        } else if self.st.temp_active {
            let r =
                libm::round(f64::from(profile) * f64::from(self.st.temp_percent) / 100.0) as u16;
            (SOURCE_TEMP, r)
        } else {
            (SOURCE_PROFILE, profile)
        };
        let algo = if source == SOURCE_CONTROL_IQ { rate } else { 0 };
        let temp = if source == SOURCE_TEMP { rate } else { 0 };
        self.history_basal_delivery(io, at_ms, source, rate, profile, algo, temp);

        let rate_u = f64::from(rate) / 1000.0;
        self.cycle.rate = rate_u;
        let units = rate_u * CYCLE_HOURS;
        self.st.reservoir = (self.st.reservoir - units).max(0.0);
        self.iob_record_deviation(at_ms, units - f64::from(profile) / 1000.0 * CYCLE_HOURS);
        if suspended {
            self.cycle.crossed_while_suspended = true;
        }
        self.cycle.next_ms = at_ms + TD_BASAL_CYCLE_MS;
        self.cycle_event(io, at_ms + GROWTH_DELAY_MS, CYCLE_GROWTH, units);
        self.cycle_event(io, at_ms + DAILY_RECORD_DELAY_MS, CYCLE_DAILY_RECORD, 0.0);
        if at_ms > self.cycle.through_ms {
            self.cycle.through_ms = at_ms;
        }
    }

    fn apply_cycle_event(&mut self, io: &dyn TandemIo, e: TdCycleEvent) {
        let day = i64::from(self.pump_time_at(io, e.at_ms) / 86400);
        if day != self.cycle.daily_day {
            self.cycle.daily_day = day;
            self.cycle.daily_total = 0.0;
        }
        if e.kind == CYCLE_GROWTH {
            self.cycle.daily_total += e.units;
        } else {
            let total = self.cycle.daily_total;
            let rate = self.cycle.rate;
            self.history_daily_basal(io, e.at_ms, total, rate);
        }
        if e.at_ms > self.cycle.through_ms {
            self.cycle.through_ms = e.at_ms;
        }
    }

    fn take_temp_rate(&mut self, io: &dyn TandemIo, at_ms: i64) -> bool {
        if !self.st.temp_active {
            return false;
        }
        self.st.temp_active = false;
        let id = self.st.temp_rate_id;
        let end_ms = self.st.temp_end_ms;
        self.history_temp_rate_completed(io, id, end_ms, at_ms);
        true
    }

    fn cycle_advance_inner(
        &mut self,
        io: &mut dyn TandemIo,
        until_ms: i64,
        expire_temps: bool,
    ) -> i32 {
        let mut expired = 0i32;
        loop {
            #[derive(PartialEq, Eq)]
            enum Step {
                Done,
                TempExpiry,
                Event,
                Boundary,
            }
            let mut step = Step::Done;
            let mut at = until_ms;
            if expire_temps
                && self.st.temp_active
                && self.st.temp_end_ms != 0
                && self.st.temp_end_ms <= until_ms
            {
                step = Step::TempExpiry;
                at = self.st.temp_end_ms;
            }
            if self.cycle.n_events > 0
                && self.cycle.events[0].at_ms <= until_ms
                && (step == Step::Done || self.cycle.events[0].at_ms < at)
            {
                step = Step::Event;
                at = self.cycle.events[0].at_ms;
            }
            if self.cycle.next_ms <= until_ms && (step == Step::Done || self.cycle.next_ms < at) {
                step = Step::Boundary;
                at = self.cycle.next_ms;
            }
            match step {
                Step::TempExpiry => {
                    if self.take_temp_rate(io, at) {
                        expired += 1;
                    }
                }
                Step::Event => {
                    let e = self.cycle.events[0];
                    let n = usize::from(self.cycle.n_events);
                    self.cycle.events.copy_within(1..n, 0);
                    self.cycle.n_events -= 1;
                    self.apply_cycle_event(io, e);
                }
                Step::Boundary => {
                    self.write_cycle(io, at);
                }
                Step::Done => {
                    if until_ms > self.cycle.through_ms {
                        self.cycle.through_ms = until_ms;
                    }
                    self.follow_profile_at(io, until_ms);
                    return expired;
                }
            }
        }
    }

    pub fn cycle_advance(&mut self, io: &mut dyn TandemIo) {
        if self.st.basal_cycle {
            let now = io.now_ms();
            self.cycle_advance_inner(io, now, true);
        }
    }

    fn cycle_start(&mut self, io: &mut dyn TandemIo) {
        let now = io.now_ms();
        self.cycle.pcm = self.current_pcm();
        self.cycle.segment = -1;
        if self.st.n_profiles > 0 && self.st.profiles[0].n_segments > 0 {
            let min = self.pump_minute_at(io, now);
            self.cycle.segment = Self::idp_segment_in_force(&self.st.profiles[0], min) as i8;
        }
        self.cycle.crossed_while_suspended = false;
        self.cycle.through_ms = now;
        self.cycle.next_ms = now;
        self.cycle_advance_inner(io, now, true);
    }

    pub fn set_basal_cycle(&mut self, io: &mut dyn TandemIo, on: bool) {
        if on == self.st.basal_cycle {
            return;
        }
        self.st.basal_cycle = on;
        self.changed();
        if on {
            self.cycle_start(io);
        } else {
            self.cycle.n_events = 0;
        }
    }

    pub fn delivery_init(&mut self, io: &mut dyn TandemIo) {
        let now = io.now_ms();
        self.last_tick_ms = now;
        self.saved_ms = now;
        self.cycle.daily_day = -1;
        self.cycle.segment = -1;
        self.cycle.pcm = PCM_OPEN_LOOP;
        if self.st.basal_cycle {
            self.cycle_start(io);
        }
    }

    pub fn bolus_start(
        &mut self,
        io: &mut dyn TandemIo,
        bolus_id: u32,
        milliunits: u32,
        type_bitmask: i8,
    ) {
        self.st.bolus_active = true;
        self.st.bolus_total = milliunits;
        self.st.bolus_delivered = 0.0;
        self.st.bolus_start_ms = io.now_ms();
        self.st.bolus_id = bolus_id;
        self.st.bolus_source = TD_BOLUS_SOURCE_BLUETOOTH;
        self.st.bolus_type = type_bitmask;
        if bolus_id > self.st.next_bolus_id {
            self.st.next_bolus_id = bolus_id;
        }
        self.history_bolus_activated(io, bolus_id, f64::from(milliunits) / 1000.0);
        self.changed();
        self.qualifying_event(io, TD_QE_BOLUS_CHANGE);
    }

    fn bolus_ended(&mut self, io: &dyn TandemIo, end_reason: u8) {
        self.st.bolus_active = false;
        self.st.last_bolus_valid = true;
        self.st.last_bolus_id = self.st.bolus_id;
        self.st.last_bolus_requested = self.st.bolus_total;
        self.st.last_bolus_delivered = self.st.bolus_delivered;
        self.st.last_bolus_source = self.st.bolus_source;
        self.st.last_bolus_type = self.st.bolus_type;
        self.st.last_bolus_end_reason = end_reason;
        self.st.last_bolus_end_ms = io.now_ms();
        self.st.last_bolus_since_reset = self.time_since_reset(io);
        let id = self.st.bolus_id;
        let del = self.st.bolus_delivered;
        let req = f64::from(self.st.bolus_total) / 1000.0;
        self.history_bolus_completed(io, id, del, req, end_reason);
        self.changed();
    }

    pub fn bolus_stop(&mut self, io: &dyn TandemIo) -> bool {
        if !self.st.bolus_active {
            return false;
        }
        self.bolus_ended(io, TD_BOLUS_STOPPED);
        true
    }

    fn bolus_tick(&mut self, io: &mut dyn TandemIo, now: i64) {
        if !self.st.bolus_active {
            return;
        }
        let elapsed = td_seconds(now - self.st.bolus_start_ms).max(0.0);
        let total = f64::from(self.st.bolus_total) / 1000.0;
        let expected = (BOLUS_UNITS_PER_SECOND * elapsed).min(total);
        let before = self.st.bolus_delivered;
        self.st.bolus_delivered = expected;
        self.iob_record_bolus();
        if self.st.bolus_delivered - before > 0.0 {
            self.use_insulin(self.st.bolus_delivered - before);
        }
        if self.st.bolus_delivered >= total {
            // Notify phone BEFORE writing completion history record (matches faketandem).
            self.st.bolus_active = false;
            self.qualifying_event(io, TD_QE_BOLUS_CHANGE);
            self.bolus_ended(io, TD_BOLUS_COMPLETED);
        }
    }

    pub fn temp_rate_end(&mut self, io: &mut dyn TandemIo, at_ms: i64) -> bool {
        if self.st.basal_cycle {
            self.cycle_advance_inner(io, at_ms, false);
        }
        if !self.take_temp_rate(io, at_ms) {
            return false;
        }
        self.changed();
        true
    }

    pub fn temp_rate_set(
        &mut self,
        io: &mut dyn TandemIo,
        percent: u8,
        minutes: i32,
        temp_rate_id: u16,
    ) {
        let now = io.now_ms();
        if self.st.temp_rate_id != temp_rate_id {
            self.temp_rate_end(io, now);
        }
        self.cycle_advance(io);
        self.st.temp_active = true;
        self.st.temp_percent = percent;
        self.st.temp_start_ms = now;
        self.st.temp_end_ms = now + i64::from(minutes) * 60_000;
        self.st.temp_rate_id = temp_rate_id;
        self.history_temp_rate_activated(io);
        if self.st.basal_cycle {
            self.history_set_temp_rate_response(io, temp_rate_id);
        }
        self.changed();
        self.qualifying_event(io, TD_QE_BASAL_CHANGE);
    }

    pub fn temp_rate_stop(&mut self, io: &mut dyn TandemIo) {
        if self.st.temp_rate_id != 0 {
            let now = io.now_ms();
            self.temp_rate_end(io, now);
        }
        self.cycle_advance(io);
        self.st.temp_active = false;
        self.st.temp_percent = 0;
        self.st.temp_start_ms = 0;
        self.st.temp_end_ms = 0;
        self.st.temp_rate_id = 0;
        self.changed();
        self.qualifying_event(io, TD_QE_BASAL_CHANGE);
    }

    pub fn suspend(&mut self, io: &mut dyn TandemIo) {
        let now = io.now_ms();
        self.cycle_advance(io);
        if self.st.suspended {
            return;
        }
        self.st.suspended = true;
        let bolus = self.bolus_stop(io);
        let temp = self.temp_rate_end(io, now);
        self.history_suspended(io);
        if self.st.basal_cycle {
            self.cycle.crossed_while_suspended = false;
            self.pcm_change(io, now, PCM_NO_CONTROL, true);
        }
        self.changed();
        if bolus {
            self.qualifying_event(io, TD_QE_BOLUS_CHANGE);
        }
        if temp {
            self.qualifying_event(io, TD_QE_BASAL_CHANGE);
        }
        self.qualifying_event(io, TD_QE_PUMP_SUSPEND);
    }

    pub fn resume(&mut self, io: &mut dyn TandemIo) {
        let now = io.now_ms();
        self.cycle_advance(io);
        if !self.st.suspended {
            return;
        }
        self.st.suspended = false;
        self.history_resumed(io);
        if self.st.basal_cycle {
            let pcm = self.current_pcm();
            self.pcm_change(io, now, pcm, false);
            if self.cycle.crossed_while_suspended {
                self.cycle.crossed_while_suspended = false;
                self.cycle.next_ms = now;
                self.write_cycle(io, now);
            }
        }
        self.changed();
        self.qualifying_event(io, TD_QE_PUMP_RESUME);
    }

    pub fn closed_loop_set(&mut self, io: &mut dyn TandemIo, on: bool) {
        let now = io.now_ms();
        self.cycle_advance(io);
        let changed = self.st.closed_loop != on;
        self.st.closed_loop = on;
        self.changed();
        if !changed || !self.st.basal_cycle {
            return;
        }
        if on {
            self.temp_rate_end(io, now);
        }
        if !self.st.suspended && self.current_pcm() != self.cycle.pcm {
            let pcm = self.current_pcm();
            self.pcm_change(io, now, pcm, false);
        }
    }

    fn temp_rate_tick(&mut self, io: &mut dyn TandemIo, now: i64) {
        if self.st.temp_active && now > self.st.temp_end_ms {
            let end_ms = self.st.temp_end_ms;
            if self.temp_rate_end(io, end_ms) {
                self.qualifying_event(io, TD_QE_BASAL_CHANGE);
            }
        }
    }

    fn basal_tick(&mut self, now: i64, elapsed_ms: i64) {
        let profile = self.profile_rate();
        let rate = if self.st.suspended {
            0.0
        } else if self.st.temp_active {
            self.temp_rate()
        } else {
            profile
        };
        let seconds = td_seconds(elapsed_ms);
        let delivered = rate / 3600.0 * seconds;
        self.use_insulin(delivered);
        self.iob_record_deviation(now, delivered - profile / 3600.0 * seconds);
    }

    fn battery_tick(&mut self, elapsed_ms: i64) {
        self.battery_drain += 100.0 / (7.0 * 24.0 * 3600.0) * td_seconds(elapsed_ms);
        let whole = self.battery_drain as i32;
        if whole == 0 {
            return;
        }
        self.battery_drain -= f64::from(whole);
        self.st.battery = if whole > i32::from(self.st.battery) {
            0
        } else {
            self.st.battery - whole as u8
        };
        self.drifted = true;
    }

    fn raise_alert_tick(&mut self, io: &mut dyn TandemIo, bit: u8) {
        if let Some(a) = self.note_raise(io, TdNote::Alert, bit, 0) {
            let now = io.now_ms();
            self.history_note_activated(io, &a, now);
            self.qualifying_event(io, TD_QE_ALERT);
        }
    }

    fn alerts_tick(&mut self, io: &mut dyn TandemIo) {
        if self.st.reservoir >= 20.0 {
            self.low_reservoir_raised = false;
        } else if !self.low_reservoir_raised {
            self.low_reservoir_raised = true;
            self.raise_alert_tick(io, TD_ALERT_LOW_INSULIN);
            self.qualifying_event(io, TD_QE_REMAINING_INSULIN);
        }
        if self.st.battery >= 20 {
            self.low_battery_raised = false;
        } else if !self.low_battery_raised {
            self.low_battery_raised = true;
            self.raise_alert_tick(io, TD_ALERT_LOW_POWER);
            self.qualifying_event(io, TD_QE_BATTERY);
        }
    }

    pub fn tick(&mut self, io: &mut dyn TandemIo) {
        let now = io.now_ms();
        let mut elapsed = now - self.last_tick_ms;
        self.last_tick_ms = now;
        if !(0..=TICK_GAP_MAX_MS).contains(&elapsed) {
            let left = self.cycle.next_ms - self.cycle.through_ms;
            self.cycle.through_ms = now;
            self.cycle.next_ms = now
                + if !(0..=TD_BASAL_CYCLE_MS).contains(&left) {
                    0
                } else {
                    left
                };
            self.cycle.n_events = 0;
            elapsed = 0;
        }
        self.bolus_tick(io, now);
        self.temp_rate_tick(io, now);
        if self.st.basal_cycle {
            let expired = self.cycle_advance_inner(io, now, true);
            for _ in 0..expired {
                self.qualifying_event(io, TD_QE_BASAL_CHANGE);
            }
        } else {
            self.basal_tick(now, elapsed);
        }
        self.battery_tick(elapsed);
        self.alerts_tick(io);
        self.cartridge_tick(io);

        if self.dirty || (self.drifted && now - self.saved_ms >= SAVE_EVERY_MS) {
            self.dirty = false;
            self.drifted = false;
            self.saved_ms = now;
            io.save(&self.st);
        }
    }
}
