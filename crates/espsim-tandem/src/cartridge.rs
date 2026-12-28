//! Cartridge change, tubing fill, and cannula fill state machine.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::msgs::{LoadStatusResponse, TdMsg};
use crate::state::{
    td_seconds, TandemIo, TandemPump, TdRequest, TdWorkflow, TD_QE_REMAINING_INSULIN,
};

const READY_MS: i64 = 5000;
const DETECT_STEP_MS: i64 = 600;
const DETECT_STEPS: u8 = 5;
const FILL_MAX_SECONDS: f64 = 60.0;
const FILL_TUBING_UNITS_PER_SECOND: f64 = 0.5;
const FILL_CANNULA_UNITS_PER_SECOND: f64 = 0.05;
const RESERVOIR_MAX: f64 = 300.0;

const LOAD_CHANGE_CARTRIDGE: u8 = 0;
const LOAD_CARTRIDGE: u8 = 1;
const LOAD_PRIME_TUBING: u8 = 2;
const LOAD_PRIME_CANNULA: u8 = 3;
const PRIME_TUBING_FILLING: u8 = 1;
const PRIME_TUBING_CAN_EXIT: u8 = 2;

#[inline]
fn due(at_ms: i64, now: i64) -> bool {
    at_ms != 0 && now >= at_ms
}

impl TandemPump {
    fn stream(&mut self, io: &mut dyn TandemIo, msg: TdMsg, tx_id: u8, state: u16) {
        if !self.authenticated {
            return;
        }
        let cargo = state.to_le_bytes();
        let size = usize::from(msg.info().size);
        self.send(io, msg, tx_id, &cargo[..size]);
    }

    pub fn cartridge_ready(&mut self, io: &mut dyn TandemIo) -> bool {
        self.cartridge.ready_at_ms = 0;
        if self.cartridge.workflow != TdWorkflow::ChangeCartridge as u8 {
            return false;
        }
        self.cartridge.ready_to_change = true;
        let tx = self.cartridge.change_tx_id;
        self.stream(
            io,
            TdMsg::EnterChangeCartridgeModeStateStreamResponse,
            tx,
            2,
        );
        true
    }

    pub fn cartridge_insert(&mut self, units: f64) -> bool {
        let c = &mut self.cartridge;
        if c.workflow != TdWorkflow::ChangeCartridge as u8
            || !c.ready_to_change
            || c.detecting
            || c.loaded
            || units <= 0.0
            || units.is_nan()
            || units > RESERVOIR_MAX
        {
            return false;
        }
        c.inserted_units = units;
        true
    }

    fn detection_step(&mut self, io: &mut dyn TandemIo) {
        let step = self.cartridge.detect_step;
        if step < DETECT_STEPS {
            self.cartridge.detect_step += 1;
            self.cartridge.detect_at_ms = io.now_ms() + DETECT_STEP_MS;
        } else {
            self.cartridge.detect_at_ms = 0;
            if self.cartridge.detecting {
                let units = if self.cartridge.inserted_units > 0.0 {
                    self.cartridge.inserted_units
                } else {
                    self.st.reservoir
                };
                self.cartridge.detecting = false;
                self.cartridge.loaded = true;
                self.cartridge.inserted_units = 0.0;
                self.st.reservoir = units;
                self.history_cartridge_filled(io, units);
                self.changed();
                self.qualifying_event(io, TD_QE_REMAINING_INSULIN);
            }
        }
        let tx = self.cartridge.change_tx_id;
        let pct = u16::from(step) * 100 / u16::from(DETECT_STEPS);
        self.stream(io, TdMsg::DetectingCartridgeStateStreamResponse, tx, pct);
    }

    fn fill_button(&mut self, io: &dyn TandemIo, down: bool) {
        let now = io.now_ms();
        if down && !self.cartridge.fill_button_down {
            self.cartridge.fill_held_since_ms = now;
        } else if !down && self.cartridge.fill_button_down {
            let held = td_seconds(now - self.cartridge.fill_held_since_ms).min(FILL_MAX_SECONDS);
            let units = (held.max(0.0) * FILL_TUBING_UNITS_PER_SECOND).min(self.st.reservoir);
            self.cartridge.fill_units += units;
            self.st.reservoir -= units;
            self.changed();
        }
        self.cartridge.fill_button_down = down;
    }

    pub fn fill_tubing_button(&mut self, io: &mut dyn TandemIo, down: bool) -> bool {
        if !self.authenticated || self.cartridge.workflow != TdWorkflow::FillTubing as u8 {
            return false;
        }
        self.fill_button(io, down);
        self.cartridge.fill_limit_at_ms = if down {
            io.now_ms() + (FILL_MAX_SECONDS * 1000.0) as i64
        } else {
            0
        };
        let tx = self.cartridge.fill_tx_id;
        self.stream(
            io,
            TdMsg::FillTubingStateStreamResponse,
            tx,
            u16::from(down),
        );
        true
    }

    fn cannula_filled(&mut self, io: &mut dyn TandemIo) {
        self.cartridge.cannula_at_ms = 0;
        if !self.cartridge.cannula_filling {
            return;
        }
        self.cartridge.cannula_filling = false;
        let units = self.cartridge.cannula_units;
        self.st.reservoir = (self.st.reservoir - units).max(0.0);
        self.history_cannula_filled(io, units);
        self.changed();
        self.qualifying_event(io, TD_QE_REMAINING_INSULIN);
        let tx = self.cartridge.cannula_tx_id;
        self.stream(io, TdMsg::FillCannulaStateStreamResponse, tx, 2);
    }

    pub fn cartridge_tick(&mut self, io: &mut dyn TandemIo) {
        let now = io.now_ms();
        if due(self.cartridge.ready_at_ms, now) {
            self.cartridge_ready(io);
        }
        if due(self.cartridge.detect_at_ms, now) {
            self.detection_step(io);
        }
        if due(self.cartridge.fill_limit_at_ms, now) {
            self.cartridge.fill_limit_at_ms = 0;
            self.fill_tubing_button(io, false);
        }
        if due(self.cartridge.cannula_at_ms, now) {
            self.cannula_filled(io);
        }
    }

    pub fn dispatch_cartridge(
        &mut self,
        io: &mut dyn TandemIo,
        rq: &TdRequest<'_>,
    ) -> Option<bool> {
        match rq.id {
            TdMsg::LoadStatusRequest => {
                if !self.authenticated {
                    return Some(false);
                }
                let c = &self.cartridge;
                let mut m = LoadStatusResponse::default();
                if c.workflow == TdWorkflow::ChangeCartridge as u8 {
                    m.is_loading_active_id = 1;
                    m.load_state_id = LOAD_CHANGE_CARTRIDGE;
                } else if c.workflow == TdWorkflow::FillTubing as u8 {
                    m.is_loading_active_id = 1;
                    m.load_state_id = LOAD_PRIME_TUBING;
                    m.prime_status_id = if c.fill_button_down {
                        PRIME_TUBING_FILLING
                    } else {
                        PRIME_TUBING_CAN_EXIT
                    };
                } else if c.detecting || c.loaded {
                    m.is_loading_active_id = 1;
                    m.load_state_id = LOAD_CARTRIDGE;
                } else if c.cannula_filling {
                    m.is_loading_active_id = 1;
                    m.load_state_id = LOAD_PRIME_CANNULA;
                }
                let mut cargo = [0u8; LoadStatusResponse::SIZE];
                let n = m.encode(&mut cargo);
                self.reply(io, rq, TdMsg::LoadStatusResponse, &cargo[..n]);
                Some(true)
            }
            TdMsg::EnterChangeCartridgeModeRequest => {
                if !self.authenticated {
                    return Some(false);
                }
                if self.cartridge.workflow != TdWorkflow::None as u8
                    || !self.st.suspended
                    || self.cartridge.detecting
                    || self.cartridge.loaded
                {
                    self.reply_status(io, rq, TdMsg::EnterChangeCartridgeModeResponse, 1);
                    return Some(true);
                }
                self.cartridge.workflow = TdWorkflow::ChangeCartridge as u8;
                self.cartridge.change_tx_id = rq.tx_id;
                self.cartridge.ready_to_change = false;
                self.cartridge.inserted_units = 0.0;
                self.cartridge.detect_at_ms = 0;
                self.cartridge.ready_at_ms = io.now_ms() + READY_MS;
                self.reply_status(io, rq, TdMsg::EnterChangeCartridgeModeResponse, 0);
                self.stream(
                    io,
                    TdMsg::EnterChangeCartridgeModeStateStreamResponse,
                    rq.tx_id,
                    0,
                );
                Some(true)
            }
            TdMsg::ExitChangeCartridgeModeRequest => {
                if !self.authenticated {
                    return Some(false);
                }
                if self.cartridge.workflow != TdWorkflow::ChangeCartridge as u8 {
                    self.reply_status(io, rq, TdMsg::ExitChangeCartridgeModeResponse, 1);
                    return Some(true);
                }
                self.cartridge.workflow = TdWorkflow::None as u8;
                self.cartridge.fill_button_down = false;
                self.cartridge.ready_to_change = false;
                self.cartridge.ready_at_ms = 0;
                self.reply_status(io, rq, TdMsg::ExitChangeCartridgeModeResponse, 0);
                if self.cartridge.detecting || self.cartridge.loaded {
                    return Some(true);
                }
                self.cartridge.detecting = true;
                self.cartridge.change_tx_id = rq.tx_id;
                self.cartridge.detect_step = 1;
                self.cartridge.detect_at_ms = io.now_ms() + DETECT_STEP_MS;
                self.stream(
                    io,
                    TdMsg::DetectingCartridgeStateStreamResponse,
                    rq.tx_id,
                    0,
                );
                Some(true)
            }
            TdMsg::EnterFillTubingModeRequest => {
                if !self.authenticated {
                    return Some(false);
                }
                if self.cartridge.workflow != TdWorkflow::None as u8 {
                    self.reply_status(io, rq, TdMsg::EnterFillTubingModeResponse, 1);
                    return Some(true);
                }
                self.cartridge.workflow = TdWorkflow::FillTubing as u8;
                self.cartridge.fill_tx_id = rq.tx_id;
                self.cartridge.fill_button_down = false;
                self.cartridge.fill_units = 0.0;
                self.reply_status(io, rq, TdMsg::EnterFillTubingModeResponse, 0);
                Some(true)
            }
            TdMsg::ExitFillTubingModeRequest => {
                if !self.authenticated {
                    return Some(false);
                }
                if self.cartridge.workflow != TdWorkflow::FillTubing as u8 {
                    self.reply_status(io, rq, TdMsg::ExitFillTubingModeResponse, 1);
                    return Some(true);
                }
                self.fill_button(io, false);
                self.cartridge.fill_limit_at_ms = 0;
                self.cartridge.workflow = TdWorkflow::None as u8;
                let filled = self.cartridge.fill_units > 0.0;
                if filled {
                    self.cartridge.loaded = false;
                    let units = self.cartridge.fill_units;
                    self.history_tubing_filled(io, units);
                    self.qualifying_event(io, TD_QE_REMAINING_INSULIN);
                }
                self.reply_status(io, rq, TdMsg::ExitFillTubingModeResponse, 0);
                self.stream(
                    io,
                    TdMsg::ExitFillTubingModeStateStreamResponse,
                    rq.tx_id,
                    u16::from(filled),
                );
                Some(true)
            }
            TdMsg::FillCannulaRequest => {
                if !self.authenticated {
                    return Some(false);
                }
                let milliunits = u16::from_le_bytes([rq.cargo[0], rq.cargo[1]]);
                if milliunits == 0
                    || !self.st.suspended
                    || self.cartridge.workflow != TdWorkflow::None as u8
                    || self.cartridge.cannula_filling
                {
                    self.reply_status(io, rq, TdMsg::FillCannulaResponse, 1);
                    return Some(true);
                }
                self.cartridge.cannula_filling = true;
                let units = f64::from(milliunits) / 1000.0;
                self.cartridge.cannula_units = units;
                self.cartridge.cannula_tx_id = rq.tx_id;
                let delay = libm::round(units / FILL_CANNULA_UNITS_PER_SECOND * 1000.0) as i64;
                self.cartridge.cannula_at_ms = io.now_ms() + delay;
                self.reply_status(io, rq, TdMsg::FillCannulaResponse, 0);
                self.stream(io, TdMsg::FillCannulaStateStreamResponse, rq.tx_id, 0);
                Some(true)
            }
            _ => None,
        }
    }
}
