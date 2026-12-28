//! JSON status rendering for the web control panel.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use core::fmt::Write;

use crate::state::{TandemIo, TandemPump};

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let b = s.as_bytes();
        if self.pos + b.len() > self.buf.len() {
            self.overflow = true;
            return Err(core::fmt::Error);
        }
        self.buf[self.pos..self.pos + b.len()].copy_from_slice(b);
        self.pos += b.len();
        Ok(())
    }
}

impl TandemPump {
    /// Format pump status as JSON into `out`. Returns length written, or `0` if `out` is too small.
    pub fn status_json(&self, io: &dyn TandemIo, out: &mut [u8]) -> usize {
        let mut name_buf = [0u8; 24];
        let name_len = self.st.advertised_name(&mut name_buf);
        let name = core::str::from_utf8(&name_buf[..name_len]).unwrap_or("");
        let now = io.now_ms();
        let temp_left = if self.st.temp_active && self.st.temp_end_ms > now {
            (self.st.temp_end_ms - now) / 1000
        } else {
            0
        };
        let rate = if self.st.suspended {
            0.0
        } else if self.st.temp_active {
            self.temp_rate()
        } else {
            self.profile_rate()
        };
        let history_records = if self.st.history_next > 0 {
            self.st.history_next - 1
        } else {
            0
        };

        let mut w = SliceWriter {
            buf: out,
            pos: 0,
            overflow: false,
        };
        let res = write!(
            w,
            "{{\"name\":\"{}\",\"serial\":\"{}\",\"pairingCode\":\"{}\",\"pairingState\":{},\
             \"paired\":{},\"connected\":{},\"session\":{},\"apiVersion\":\"{}.{}\",\
             \"timeSinceReset\":{},\"reservoir\":{:.2},\"battery\":{},\"suspended\":{},\
             \"profileRate\":{:.3},\"rate\":{:.3},\"tempActive\":{},\"tempPercent\":{},\"tempLeft\":{},\
             \"bolusActive\":{},\"bolusTotal\":{:.3},\"bolusDelivered\":{:.3},\"iob\":{:.2},\
             \"controlIq\":{},\"basalCycle\":{},\"historyRecords\":{},\"historyKept\":{},\"workflow\":{},\
             \"cartridgeReady\":{},\"cartridgeLoaded\":{},\"fillButtonDown\":{},\"alerts\":[",
            name,
            self.st.serial_str(),
            self.st.pairing_code_str(),
            self.st.pairing_state,
            self.st.paired,
            self.connected,
            self.authenticated,
            self.st.api_major,
            self.st.api_minor,
            self.time_since_reset(io),
            self.st.reservoir,
            self.st.battery,
            self.st.suspended,
            self.profile_rate(),
            rate,
            self.st.temp_active,
            self.st.temp_percent,
            temp_left,
            self.st.bolus_active,
            f64::from(self.st.bolus_total) / 1000.0,
            self.st.bolus_delivered,
            self.iob_displayed(io),
            self.st.closed_loop,
            self.st.basal_cycle,
            history_records,
            self.history_kept_count(),
            self.cartridge.workflow,
            self.cartridge.ready_to_change,
            self.cartridge.loaded,
            self.cartridge.fill_button_down,
        );
        if res.is_err() {
            return 0;
        }
        let standing = self.st.alerts.iter().take(usize::from(self.st.n_alerts));
        for (i, a) in standing.enumerate() {
            if write!(
                w,
                "{}{{\"category\":{},\"bit\":{}}}",
                if i > 0 { "," } else { "" },
                a.category,
                a.bit
            )
            .is_err()
            {
                return 0;
            }
        }
        if write!(w, "]}}").is_err() || w.overflow {
            return 0;
        }
        w.pos
    }
}
