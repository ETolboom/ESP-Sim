//! Simulated Dexcom G6 transmitter and G7 sensor core.
//!
//! TEST EQUIPMENT ONLY: the glucose readings are made up. Never let an app
//! that controls a real pump or pod read them.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use espsim_crypto::{aes128_encrypt_block, crc16_xmodem};

#[cfg(feature = "person")]
use crate::person;

pub const CGM_READING_INTERVAL: i64 = 300;
pub const CGM_HISTORY: usize = 36;
pub const CGM_WAVE_PERIOD: f64 = 3600.0;
pub const CGM_STATE_VERSION: u8 = 1;

pub const CGM_STATE_STOPPED: u8 = 1;
pub const CGM_STATE_WARMUP: u8 = 2;
pub const CGM_STATE_G6_FIRST_CALIBRATION: u8 = 4;
pub const CGM_STATE_G6_SECOND_CALIBRATION: u8 = 5;
pub const CGM_STATE_OK: u8 = 6;
pub const CGM_STATE_G6_NEEDS_CALIBRATION: u8 = 7;
pub const CGM_STATE_G6_SESSION_FAILURE: u8 = 16;
pub const CGM_STATE_G7_TEMPORARY_ISSUE: u8 = 18;
pub const CGM_STATE_G7_EXPIRED: u8 = 24;
pub const CGM_STATE_G7_FAILED: u8 = 25;
pub const CGM_STATE_G7_SESSION_ENDED: u8 = 26;

pub const CGM_MEALS: usize = 8;
pub const CGM_INSULIN_BUCKETS: usize = 84;

const G6_WARMUP: i64 = 2 * 3600;
const G6_WARMUP_ANUBIS: i64 = 50 * 60;
const G6_LIFE_DAYS: u16 = 90;
const G6_LIFE_DAYS_ANUBIS: u16 = 180;
const SLOT_ANUBIS: u8 = 0x03;
const G6_LOW_STATUS: u8 = 0x81;
const G6_SESSION: i64 = 10 * 86_400;
const G7_WARMUP: i64 = 27 * 60;
const G7_SESSION: i64 = 10 * 86_400 + 12 * 3600;
const AIR_SESSION_S: i64 = 15 * 86_400;
const WINDOW: i64 = 60;
const IDLE_END: i64 = 3;
const CONN_MAX: i64 = 30;
const SLOT_RX: u8 = 0x01;
const SLOT_APP: u8 = 0x02;
const RX_GRACE: i64 = 10;
const AUTH_WAIT: i64 = 2;
const NO_TREND: u8 = 0x7f;
const G6_CAL_EVERY: i64 = 24 * 3600;

const ID_CHARS: &[u8] = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";

const G6_CODES: [(&str, u16, u16); 30] = [
    ("5915", 3100, 3600),
    ("9759", 3100, 3600),
    ("5917", 3000, 3500),
    ("9357", 3000, 3500),
    ("5931", 2900, 3400),
    ("9137", 2900, 3400),
    ("5937", 2800, 3300),
    ("7197", 2800, 3300),
    ("5951", 3100, 3500),
    ("9517", 3100, 3500),
    ("5955", 3000, 3400),
    ("9179", 3000, 3400),
    ("7171", 2700, 3300),
    ("7539", 2700, 3300),
    ("9117", 2700, 3200),
    ("7135", 2700, 3200),
    ("9159", 2600, 3200),
    ("5397", 2600, 3200),
    ("9311", 2600, 3100),
    ("5391", 2600, 3100),
    ("9371", 2500, 3100),
    ("5375", 2500, 3100),
    ("9515", 2500, 3000),
    ("5795", 2500, 3000),
    ("9551", 2400, 3000),
    ("5317", 2400, 3000),
    ("9577", 2400, 2900),
    ("5177", 2400, 2900),
    ("9713", 2300, 2900),
    ("5171", 2300, 2900),
];

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgmKind {
    Off = 0,
    G6 = 6,
    G7 = 7,
    Air = 10,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgmChr {
    Comm = 0,
    Control = 1,
    Auth = 2,
    Backfill = 3,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgmPattern {
    Manual = 0,
    Person = 1,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgmInsulin {
    SelfDosed = 0,
    Pump = 1,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgmBattery {
    Normal = 0,
    Low = 1,
    VeryLow = 2,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgmG6Start {
    Old = 0,
    Code = 1,
    NoCode = 2,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgmReading {
    pub t: u32,
    pub seq: u32,
    pub glucose: u16,
    pub state: u8,
    pub trend: i8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgmMeal {
    pub t: i64,
    pub grams: u16,
    pub absorb: u16,
    pub bolus_t: i64,
    pub bolus: u16,
    pub food: u8,
    pub delay: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct CgmPerson {
    pub g_milli: i64,
    pub minute: i64,
    pub rng: u32,
    pub drift: i32,
    pub noise: i32,
    pub pump_last: u32,
    pub pump_seen: bool,
    pub basal_milli: i32,
    pub ins: [u16; CGM_INSULIN_BUCKETS],
    pub ins_bucket: i64,
    pub meals: [CgmMeal; CGM_MEALS],
    pub planned_day: i64,
    pub exercise_t: i64,
    pub exercise_min: u16,
    pub correction_t: i64,
    pub treated_t: i64,
}

impl Default for CgmPerson {
    fn default() -> Self {
        Self {
            g_milli: 0,
            minute: 0,
            rng: 0,
            drift: 0,
            noise: 0,
            pump_last: 0,
            pump_seen: false,
            basal_milli: 0,
            ins: [0u16; CGM_INSULIN_BUCKETS],
            ins_bucket: 0,
            meals: [CgmMeal::default(); CGM_MEALS],
            planned_day: 0,
            exercise_t: 0,
            exercise_min: 0,
            correction_t: 0,
            treated_t: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CgmState {
    pub version: u8,
    pub kind: u8,
    pub id: [u8; 8],
    pub addr: [u8; 6],
    pub activated: i64,
    pub session_start: i64,
    pub warmup_done: i64,
    pub glucose: u16,
    pub trend: i8,
    pub forced_state: u8,
    pub signal_loss: bool,
    pub next_n: u32,
    pub delivered: u32,
    pub calibration: u16,
    pub calibration_t: u32,
    pub n_hist: u8,
    pub hist: [CgmReading; CGM_HISTORY],
    pub pattern: u8,
    pub insulin_source: u8,
    pub isf: u16,
    pub icr: u16,
    pub basal_need: u16,
    pub person: CgmPerson,
    pub delivered_rx: u32,
    pub anubis: bool,
    pub battery: u8,
    pub code: [u8; 5],
    pub start_mode: u8,
    pub initial_cals: u8,
    pub code_a: u16,
    pub code_b: u16,
}

impl Default for CgmState {
    fn default() -> Self {
        Self {
            version: CGM_STATE_VERSION,
            kind: CgmKind::Off as u8,
            id: [0u8; 8],
            addr: [0u8; 6],
            activated: 0,
            session_start: 0,
            warmup_done: 0,
            glucose: 120,
            trend: 0,
            forced_state: 0,
            signal_loss: false,
            next_n: 0,
            delivered: 0,
            calibration: 0,
            calibration_t: 0,
            n_hist: 0,
            hist: [CgmReading::default(); CGM_HISTORY],
            pattern: 0,
            insulin_source: 0,
            isf: 45,
            icr: 10,
            basal_need: 80,
            person: CgmPerson::default(),
            delivered_rx: 0,
            anubis: false,
            battery: 0,
            code: [0u8; 5],
            start_mode: 0,
            initial_cals: 0,
            code_a: 0,
            code_b: 0,
        }
    }
}

pub trait CgmIo {
    fn send(&mut self, chr: CgmChr, data: &[u8]);
    fn disconnect(&mut self);
    fn advertise(&mut self, on: bool, name: &str, addr: &[u8; 6]);
    fn now(&self) -> i64;
    fn random(&mut self, out: &mut [u8]);
    fn save(&mut self, _st: &CgmState) {}
    fn log(&mut self, _msg: &str) {}
    fn debug(&mut self, _msg: &str) {}
    fn utc_offset(&self) -> i32 {
        0
    }
    fn pump_insulin(&mut self) -> i64 {
        -1
    }
    fn on_reading(&mut self, _r: &CgmReading) {}
}

pub struct Cgm {
    pub st: CgmState,
    pub connected: bool,
    pub sent_glucose: bool,
    pub authed: bool,
    pub challenge: [u8; 8],
    pub auth_value: [u8; 17],
    pub auth_len: u8,
    pub connected_at: i64,
    pub last_activity: i64,
    pub prev_delivered: u32,
    pub slot: u8,
    pub bounces: i32,
    pub bounced: bool,
    pub fresh: bool,
    pub auth_sub: bool,
    pub auth_push_at: i64,
    pub slot_named: bool,
    pub pushed_seq: u32,
    pub advertising: bool,
    pub window_end: i64,
    pub rx_until: i64,
    pub wave_t0: i64,
    pub force_until: i64,
}

#[inline]
fn put16(p: &mut [u8], v: u16) {
    let b = v.to_le_bytes();
    p[0] = b[0];
    p[1] = b[1];
}

#[inline]
fn put32(p: &mut [u8], v: u32) {
    let b = v.to_le_bytes();
    p[..4].copy_from_slice(&b);
}

#[inline]
fn get32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

#[inline]
fn with_crc(p: &mut [u8], n: usize) -> usize {
    let crc = cgm_crc16(&p[..n]);
    put16(&mut p[n..n + 2], crc);
    n + 2
}

/// CRC-CCITT (XModem), matching CGMBLEKit.
pub fn cgm_crc16(p: &[u8]) -> u16 {
    crc16_xmodem(p)
}

/// G6 auth hash: first 8 bytes of AES-128-ECB(data || data) under "00" + id + "00" + id.
pub fn cgm_g6_hash(id: &str, data: &[u8; 8]) -> [u8; 8] {
    let idb = id.as_bytes();
    let mut key = [0u8; 16];
    key[0..2].copy_from_slice(b"00");
    key[2..8].copy_from_slice(&idb[..6]);
    key[8..10].copy_from_slice(b"00");
    key[10..16].copy_from_slice(&idb[..6]);
    let mut input = [0u8; 16];
    input[..8].copy_from_slice(data);
    input[8..16].copy_from_slice(data);
    let enc = aes128_encrypt_block(&key, &input);
    let mut out = [0u8; 8];
    out.copy_from_slice(&enc[..8]);
    out
}

pub fn cgm_valid_g6_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 6 && b.iter().all(|c| ID_CHARS.contains(c))
}

fn cstr_from_buf(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

fn copy_cstr(dst: &mut [u8], src: &str) {
    dst.fill(0);
    let max = dst.len().saturating_sub(1);
    let bytes = src.as_bytes();
    let n = bytes.len().min(max);
    dst[..n].copy_from_slice(&bytes[..n]);
}

pub fn cgm_name(st: &CgmState) -> String {
    let id = cstr_from_buf(&st.id);
    if st.kind == CgmKind::G6 as u8 {
        let suffix = if id.len() >= 4 { &id[4..] } else { "" };
        format!("Dexcom{suffix}")
    } else if st.kind == CgmKind::G7 as u8 {
        format!("DXCM{id}")
    } else if st.kind == CgmKind::Air as u8 {
        format!("CSAir {id}")
    } else {
        String::new()
    }
}

fn random_chars(io: &mut dyn CgmIo, out: &mut [u8]) {
    let mut r = [0u8; 8];
    io.random(&mut r[..out.len()]);
    for (dst, &rb) in out.iter_mut().zip(r.iter()) {
        *dst = ID_CHARS[(rb as usize) % ID_CHARS.len()];
    }
}

pub fn cgm_g6_code_values(code: &str) -> Option<(u16, u16)> {
    if code.len() != 4 {
        return None;
    }
    for &(c, a, b) in &G6_CODES {
        if c == code {
            return Some((a, b));
        }
    }
    None
}

fn g6_known_values(a: u16, b: u16) -> bool {
    G6_CODES.iter().any(|&(_, ca, cb)| ca == a && cb == b)
}

fn g6_new_code(st: &mut CgmState, io: &mut dyn CgmIo) {
    let mut r = [0u8; 1];
    io.random(&mut r);
    let code = G6_CODES[(r[0] as usize) % G6_CODES.len()].0;
    copy_cstr(&mut st.code, code);
}

fn g6_warmup(st: &CgmState) -> i64 {
    if st.anubis {
        G6_WARMUP_ANUBIS
    } else {
        G6_WARMUP
    }
}

#[inline]
fn tx_time(st: &CgmState, t: i64) -> u32 {
    if t > st.activated {
        (t - st.activated) as u32
    } else {
        0
    }
}

pub fn cgm_state_fresh(kind: CgmKind, id: Option<&str>, now: i64, io: &mut dyn CgmIo) -> CgmState {
    let mut st = CgmState {
        version: CGM_STATE_VERSION,
        kind: kind as u8,
        ..CgmState::default()
    };
    match kind {
        CgmKind::G6 => {
            if let Some(s) = id.filter(|s| cgm_valid_g6_id(s)) {
                copy_cstr(&mut st.id, s);
            } else {
                st.id[0] = b'8';
                st.id[1] = b'1';
                random_chars(io, &mut st.id[2..6]);
            }
        }
        CgmKind::G7 => {
            random_chars(io, &mut st.id[..2]);
        }
        CgmKind::Air => {
            let s = id.unwrap_or("0000");
            let take = s.len().min(4);
            st.id[..take].copy_from_slice(&s.as_bytes()[..take]);
        }
        CgmKind::Off => {}
    }
    io.random(&mut st.addr);
    st.addr[5] |= 0xc0;
    st.activated = now;
    st.session_start = now;
    st.warmup_done = now
        + match kind {
            CgmKind::G6 => G6_WARMUP,
            CgmKind::Air => 0,
            _ => G7_WARMUP,
        };
    if kind == CgmKind::G6 {
        g6_new_code(&mut st, io);
    }
    st.glucose = 120;
    st.isf = 45;
    st.icr = 10;
    st.basal_need = 80;
    st
}

pub fn cgm_current_state(st: &CgmState, now: i64) -> u8 {
    if st.forced_state != 0 {
        return st.forced_state;
    }
    if st.kind == CgmKind::G6 as u8 {
        if st.session_start == 0 || now - st.session_start >= G6_SESSION {
            return CGM_STATE_STOPPED;
        }
    } else {
        let dur = if st.kind == CgmKind::Air as u8 {
            AIR_SESSION_S
        } else {
            G7_SESSION
        };
        if now - st.activated >= dur {
            return CGM_STATE_G7_SESSION_ENDED;
        }
    }
    if now < st.warmup_done {
        return CGM_STATE_WARMUP;
    }
    if st.kind == CgmKind::G6 as u8 && st.start_mode == CgmG6Start::NoCode as u8 {
        if st.initial_cals >= 2 {
            return CGM_STATE_G6_FIRST_CALIBRATION;
        }
        if st.initial_cals == 1 {
            return CGM_STATE_G6_SECOND_CALIBRATION;
        }
        if now - i64::from(st.calibration_t) >= G6_CAL_EVERY {
            return CGM_STATE_G6_NEEDS_CALIBRATION;
        }
    }
    CGM_STATE_OK
}

pub fn cgm_g6_time_msg(st: &CgmState, now: i64, out: &mut [u8; 16]) -> usize {
    *out = [0u8; 16];
    out[0] = 0x25;
    out[1] = if st.battery != 0 { G6_LOW_STATUS } else { 0 };
    put32(&mut out[2..6], tx_time(st, now));
    let ss = if st.session_start != 0 {
        tx_time(st, st.session_start)
    } else {
        0xffff_ffff
    };
    put32(&mut out[6..10], ss);
    out[10] = 0x01;
    with_crc(out, 14)
}

pub fn cgm_g6_battery_msg(st: &CgmState, now: i64, out: &mut [u8; 12]) -> usize {
    const VA: [u16; 3] = [316, 300, 290];
    const VB: [u16; 3] = [303, 275, 270];
    let lv = usize::from(st.battery.min(CgmBattery::VeryLow as u8));
    let days = if now > st.activated {
        (now - st.activated) / 86_400
    } else {
        0
    };
    out[0] = 0x23;
    out[1] = if lv != 0 { G6_LOW_STATUS } else { 0 };
    put16(&mut out[2..4], VA[lv]);
    put16(&mut out[4..6], VB[lv]);
    put16(&mut out[6..8], 717);
    out[8] = days.min(255) as u8;
    out[9] = 36;
    with_crc(out, 10)
}

pub fn cgm_g6_glucose_msg(st: &CgmState, r: &CgmReading, opcode: u8, out: &mut [u8; 16]) -> usize {
    out[0] = opcode;
    out[1] = if st.battery != 0 { G6_LOW_STATUS } else { 0 };
    put32(&mut out[2..6], r.seq);
    put32(&mut out[6..10], tx_time(st, i64::from(r.t)));
    put16(&mut out[10..12], r.glucose);
    out[12] = r.state;
    out[13] = r.trend as u8;
    with_crc(out, 14)
}

pub fn cgm_g7_glucose_msg(st: &CgmState, r: &CgmReading, now: i64, out: &mut [u8; 19]) -> usize {
    let age = if now > i64::from(r.t) {
        (now - i64::from(r.t)).min(0xffff) as u16
    } else {
        0
    };
    let has = r.glucose != 0;
    out[0] = 0x4e;
    out[1] = 0;
    put32(&mut out[2..6], tx_time(st, now));
    put16(&mut out[6..8], r.seq as u16);
    out[8] = 0;
    out[9] = 1;
    put16(&mut out[10..12], age);
    put16(&mut out[12..14], if has { r.glucose } else { 0xffff });
    out[14] = r.state;
    out[15] = if has { r.trend as u8 } else { NO_TREND };
    put16(&mut out[16..18], 0xffff);
    out[18] = 0x0e;
    19
}

pub fn cgm_g7_backfill_record(st: &CgmState, r: &CgmReading, out: &mut [u8; 9]) -> usize {
    let t = tx_time(st, i64::from(r.t));
    let has = r.glucose != 0;
    out[0] = t as u8;
    out[1] = (t >> 8) as u8;
    out[2] = (t >> 16) as u8;
    out[3] = 0;
    put16(&mut out[4..6], if has { r.glucose } else { 0xffff });
    out[6] = r.state;
    out[7] = 0x0e;
    out[8] = if has { r.trend as u8 } else { NO_TREND };
    9
}

impl Cgm {
    pub fn new(mut st: CgmState, io: &mut dyn CgmIo) -> Self {
        if st.kind == CgmKind::G6 as u8 && st.code[0] == 0 {
            g6_new_code(&mut st, io);
        }
        let now = io.now();
        Self {
            st,
            connected: false,
            sent_glucose: false,
            authed: false,
            challenge: [0u8; 8],
            auth_value: [0u8; 17],
            auth_len: 0,
            connected_at: 0,
            last_activity: 0,
            prev_delivered: 0,
            slot: 0,
            bounces: 0,
            bounced: false,
            fresh: false,
            auth_sub: false,
            auth_push_at: 0,
            slot_named: false,
            pushed_seq: 0,
            advertising: false,
            window_end: now + WINDOW,
            rx_until: 0,
            wave_t0: -1,
            force_until: 0,
        }
    }

    fn send(&self, io: &mut dyn CgmIo, chr: CgmChr, p: &[u8]) {
        if self.connected {
            io.debug(&format!(
                "tx chr {}: {:02x}... ({} bytes)",
                chr as u8,
                p.first().copied().unwrap_or(0),
                p.len()
            ));
            io.send(chr, p);
        }
    }

    fn advertise(&mut self, io: &mut dyn CgmIo, on: bool) {
        if self.advertising == on {
            return;
        }
        self.advertising = on;
        let name = cgm_name(&self.st);
        io.advertise(on, &name, &self.st.addr);
    }

    pub fn latest(&self) -> Option<&CgmReading> {
        if self.st.n_hist == 0 {
            None
        } else {
            Some(&self.st.hist[self.st.n_hist as usize - 1])
        }
    }

    fn make_reading(&mut self, io: &mut dyn CgmIo, n: u32, now: i64) {
        let prev_t = self.latest().map_or(0, |r| r.t);
        let prev_seq = self.latest().map_or(0, |r| r.seq);
        let seq = if prev_seq > n { prev_seq + 1 } else { n + 1 };
        let mut t = (self.st.activated + i64::from(n) * CGM_READING_INTERVAL) as u32;
        if t <= prev_t {
            t = prev_t + 1;
        }
        let mut r = CgmReading {
            t,
            seq,
            glucose: 0,
            state: cgm_current_state(&self.st, now),
            trend: self.st.trend,
        };

        #[cfg(feature = "person")]
        if self.st.pattern == CgmPattern::Person as u8 {
            person::person_advance(self, io, now);
            self.st.glucose = person::person_reading(self);
            let mut trend = 0i32;
            for i in (0..self.st.n_hist as usize).rev() {
                if self.st.hist[i].glucose != 0 && r.seq.wrapping_sub(self.st.hist[i].seq) == 3 {
                    trend =
                        (i32::from(self.st.glucose) - i32::from(self.st.hist[i].glucose)) * 10 / 15;
                    break;
                }
            }
            r.trend = trend.clamp(-80, 80) as i8;
        }

        if r.state == CGM_STATE_OK || r.state == CGM_STATE_G6_NEEDS_CALIBRATION {
            r.glucose = self.st.glucose;
            if self.st.pattern == CgmPattern::Manual as u8 && self.st.trend != 0 {
                let slope = f64::from(self.st.trend) / 10.0;
                let w = 2.0 * core::f64::consts::PI / CGM_WAVE_PERIOD;
                let amp = libm::fabs(slope) / (w * 60.0);
                if self.wave_t0 < 0 {
                    self.wave_t0 = i64::from(r.t);
                }
                let ph = w * (i64::from(r.t) - self.wave_t0) as f64;
                let g = libm::round(
                    f64::from(self.st.glucose)
                        + (if slope >= 0.0 { amp } else { -amp }) * libm::sin(ph),
                ) as i32;
                r.glucose = g.clamp(40, 400) as u16;
                let tr = libm::round(f64::from(self.st.trend) * libm::cos(ph)) as i32;
                r.trend = tr.clamp(-127, 127) as i8;
            }
        } else {
            r.trend = NO_TREND as i8;
        }

        if self.st.n_hist as usize == CGM_HISTORY {
            self.st.hist.copy_within(1..CGM_HISTORY, 0);
            self.st.n_hist -= 1;
        }
        self.st.hist[self.st.n_hist as usize] = r;
        self.st.n_hist += 1;
        io.log(&format!(
            "reading {}: {} mg/dL, state {}{}",
            r.seq,
            r.glucose,
            r.state,
            if self.st.signal_loss {
                " (signal loss: not sent)"
            } else {
                ""
            }
        ));
    }

    pub fn tick(&mut self, io: &mut dyn CgmIo) {
        let now = io.now();
        if self.st.kind == CgmKind::Off as u8 {
            self.advertise(io, false);
            return;
        }
        #[cfg(feature = "person")]
        if self.st.pattern == CgmPattern::Person as u8 {
            person::person_advance(self, io, now);
        }
        let n = if now > self.st.activated {
            ((now - self.st.activated) / CGM_READING_INTERVAL) as u32
        } else {
            0
        };
        if self.st.next_n > n + 1 {
            io.log(&format!(
                "next reading was due at slot {}, now at {}: resetting",
                self.st.next_n, n
            ));
            self.st.next_n = n;
        }
        if self.st.kind == CgmKind::Air as u8 {
            if self.st.n_hist == 0 || n >= self.st.next_n {
                self.make_reading(io, n, now);
                self.st.next_n = n + 1;
                io.save(&self.st);
                if let Some(r) = self.latest().copied() {
                    io.on_reading(&r);
                }
            }
            return;
        }
        if self.st.n_hist == 0 || n >= self.st.next_n {
            self.make_reading(io, n, now);
            self.st.next_n = n + 1;
            io.save(&self.st);
            self.bounces = 0;
            self.window_end = now + WINDOW;
            self.rx_until = self.window_end;
        }
        let r = self.latest().copied();
        let app_due = r.is_some_and(|r| r.seq != self.st.delivered);
        let rx_due = r.is_some_and(|r| {
            self.st.kind == CgmKind::G6 as u8
                && r.seq != self.st.delivered_rx
                && now < self.rx_until
        });
        if self.connected && self.auth_push_at != 0 && now >= self.auth_push_at {
            self.auth_push_at = 0;
            self.send(io, CgmChr::Auth, &[0x05, 0x01, 0x01]);
        }
        if !self.connected {
            let adv = ((app_due || rx_due) && !self.st.signal_loss && now < self.window_end)
                || now < self.force_until;
            self.advertise(io, adv);
        } else if (self.sent_glucose && now - self.last_activity >= IDLE_END)
            || now - self.connected_at >= CONN_MAX
        {
            io.log("hanging up");
            io.disconnect();
        }
    }

    pub fn on_connect(&mut self, io: &mut dyn CgmIo) {
        let now = io.now();
        self.connected = true;
        self.advertising = false;
        self.sent_glucose = false;
        self.authed = false;
        self.auth_len = 0;
        self.connected_at = now;
        self.last_activity = now;
        self.slot = SLOT_APP;
        self.slot_named = false;
        self.bounced = false;
        self.fresh = false;
        self.auth_sub = false;
        self.auth_push_at = 0;
        self.pushed_seq = 0;
        self.prev_delivered = self.st.delivered;
        io.log("phone connected");
    }

    fn delivered(&mut self, io: &mut dyn CgmIo, r: &CgmReading) {
        self.sent_glucose = true;
        let changed = if self.slot == SLOT_RX {
            if self.st.delivered_rx != r.seq {
                self.st.delivered_rx = r.seq;
                true
            } else {
                false
            }
        } else if self.st.delivered != r.seq {
            self.st.delivered = r.seq;
            true
        } else {
            false
        };
        if changed {
            self.fresh = true;
            io.save(&self.st);
        }
    }

    pub fn on_disconnect(&mut self, io: &mut dyn CgmIo) {
        self.connected = false;
        if let Some(r) = self.latest().copied() {
            if self.pushed_seq != 0 && !self.slot_named && r.seq == self.pushed_seq {
                self.slot = SLOT_APP;
                self.delivered(io, &r);
            }
        }
        self.pushed_seq = 0;
        if self.st.kind == CgmKind::G6 as u8 {
            let now = io.now();
            let until = now + RX_GRACE;
            if !self.fresh && !self.bounced {
                self.bounces += 1;
                if self.bounces >= 2 {
                    self.rx_until = now;
                }
            }
            if self.rx_until > until || (self.slot == SLOT_APP && self.fresh) {
                self.rx_until = until;
            }
        }
        io.log("phone disconnected");
    }

    fn push_glucose(&mut self, io: &mut dyn CgmIo) {
        let Some(r) = self.latest().copied() else {
            return;
        };
        if self.sent_glucose {
            return;
        }
        let now = io.now();
        if self.st.kind == CgmKind::G7 as u8 {
            let mut m = [0u8; 19];
            let n = cgm_g7_glucose_msg(&self.st, &r, now, &mut m);
            self.send(io, CgmChr::Control, &m[..n]);
        } else {
            let mut m = [0u8; 16];
            let n1 = cgm_g6_time_msg(&self.st, now, &mut m);
            self.send(io, CgmChr::Control, &m[..n1]);
            let n2 = cgm_g6_glucose_msg(&self.st, &r, 0x4f, &mut m);
            self.send(io, CgmChr::Control, &m[..n2]);
        }
        if self.st.kind == CgmKind::G6 as u8 && !self.slot_named {
            self.sent_glucose = true;
            self.pushed_seq = r.seq;
            return;
        }
        self.delivered(io, &r);
    }

    fn g6_backfill(
        &self,
        io: &mut dyn CgmIo,
        range: Option<(usize, usize)>,
        id: u8,
        start: u32,
        end: u32,
    ) {
        let mut frames = Vec::new();
        if let Some((first, last)) = range {
            let mut buf = Vec::with_capacity(4 + 8 * (last - first + 1));
            buf.extend_from_slice(&[0u8; 4]);
            for i in first..=last {
                let h = &self.st.hist[i];
                let mut rec = [0u8; 8];
                put32(&mut rec[0..4], tx_time(&self.st, i64::from(h.t)));
                put16(&mut rec[4..6], h.glucose);
                rec[6] = h.state;
                rec[7] = h.trend as u8;
                buf.extend_from_slice(&rec);
            }
            let mut frame_no = 1u8;
            for chunk in buf.chunks(18) {
                let mut f = Vec::with_capacity(2 + chunk.len());
                f.push(frame_no);
                f.push(id);
                f.extend_from_slice(chunk);
                frame_no = frame_no.wrapping_add(1);
                self.send(io, CgmChr::Backfill, &f);
                frames.extend_from_slice(&f);
            }
        }
        let total = frames.len() as u32;
        let mut m = [0u8; 20];
        m[0] = 0x51;
        m[1] = 0x00;
        m[2] = 0x01;
        m[3] = id;
        put32(&mut m[4..8], start);
        put32(&mut m[8..12], end);
        put32(&mut m[12..16], total);
        put16(&mut m[16..18], cgm_crc16(&frames));
        let n = with_crc(&mut m, 18);
        self.send(io, CgmChr::Control, &m[..n]);
    }

    fn send_backfill(&self, io: &mut dyn CgmIo) {
        if self.latest().is_none() || !self.sent_glucose || self.st.n_hist < 2 {
            return;
        }
        let mut first: Option<usize> = None;
        let mut last = 0usize;
        for i in 0..(self.st.n_hist as usize - 1) {
            if self.st.hist[i].seq > self.prev_delivered {
                if first.is_none() {
                    first = Some(i);
                }
                last = i;
            }
        }
        let Some(first) = first else {
            return;
        };
        io.log(&format!("backfilling {} readings", last - first + 1));
        if self.st.kind == CgmKind::G7 as u8 {
            let mut rec = [0u8; 9];
            for i in first..=last {
                let n = cgm_g7_backfill_record(&self.st, &self.st.hist[i], &mut rec);
                self.send(io, CgmChr::Backfill, &rec[..n]);
            }
            self.send(io, CgmChr::Control, &[0x59, 0x00]);
            return;
        }
        let start = tx_time(&self.st, i64::from(self.st.hist[first].t));
        let end = tx_time(&self.st, i64::from(self.st.hist[last].t));
        self.g6_backfill(io, Some((first, last)), 0, start, end);
    }

    fn g6_backfill_request(&self, io: &mut dyn CgmIo, p: &[u8]) {
        if p.len() < 12 {
            return;
        }
        let start = get32(&p[4..8]);
        let end = get32(&p[8..12]);
        let mut range: Option<(usize, usize)> = None;
        for i in 0..self.st.n_hist as usize {
            let t = tx_time(&self.st, i64::from(self.st.hist[i].t));
            if t >= start && t <= end {
                range = match range {
                    None => Some((i, i)),
                    Some((f, _)) => Some((f, i)),
                };
            }
        }
        let cnt = range.map_or(0, |(f, l)| l - f + 1);
        io.log(&format!("backfill request: {cnt} readings"));
        self.g6_backfill(io, range, p[3], start, end);
    }

    pub fn on_subscribe(&mut self, io: &mut dyn CgmIo, chr: CgmChr, on: bool) {
        io.debug(&format!(
            "{} chr {}",
            if on { "subscribe" } else { "unsubscribe" },
            chr as u8
        ));
        self.last_activity = io.now();
        if chr == CgmChr::Auth {
            self.auth_sub = on;
        }
        if !on {
            return;
        }
        match chr {
            CgmChr::Auth => {
                if self.st.kind == CgmKind::G6 as u8 && !self.slot_named {
                    self.auth_push_at = io.now() + AUTH_WAIT;
                    return;
                }
                self.send(io, CgmChr::Auth, &[0x05, 0x01, 0x01]);
            }
            CgmChr::Control => {
                if !self.authed {
                    self.push_glucose(io);
                }
            }
            CgmChr::Backfill => {
                self.send_backfill(io);
            }
            CgmChr::Comm => {}
        }
    }

    fn session_reply_info(&self, io: &mut dyn CgmIo, op: u8, info: u8, requested: u32, now: i64) {
        let mut m = [0u8; 17];
        m[0] = op;
        m[1] = 0x00;
        m[2] = info;
        put32(&mut m[3..7], requested);
        let ss = if self.st.session_start != 0 {
            tx_time(&self.st, self.st.session_start)
        } else {
            0xffff_ffff
        };
        put32(&mut m[7..11], ss);
        put32(&mut m[11..15], tx_time(&self.st, now));
        let n = with_crc(&mut m, 15);
        self.send(io, CgmChr::Control, &m[..n]);
    }

    fn g6_control(&mut self, io: &mut dyn CgmIo, p: &[u8], now: i64) {
        match p[0] {
            0x24 => {
                let mut m = [0u8; 16];
                let n = cgm_g6_time_msg(&self.st, now, &mut m);
                self.send(io, CgmChr::Control, &m[..n]);
            }
            0x30 | 0x4e => {
                if let Some(r) = self.latest().copied() {
                    let mut m = [0u8; 16];
                    let op = if p[0] == 0x30 { 0x31 } else { 0x4f };
                    let n = cgm_g6_glucose_msg(&self.st, &r, op, &mut m);
                    self.send(io, CgmChr::Control, &m[..n]);
                    self.delivered(io, &r);
                }
            }
            0x32 => {
                const TMPL: [u8; 17] = [
                    0x33, 0x00, 0x2b, 0x29, 0x00, 0x90, 0x01, 0x29, 0x00, 0xae, 0x00, 0, 0, 0, 0,
                    0, 0,
                ];
                let mut m = [0u8; 19];
                m[..17].copy_from_slice(&TMPL);
                put16(&mut m[11..13], self.st.calibration);
                let ct = if self.st.calibration != 0 {
                    tx_time(&self.st, i64::from(self.st.calibration_t))
                } else {
                    0
                };
                put32(&mut m[13..17], ct);
                let n = with_crc(&mut m, 17);
                self.send(io, CgmChr::Control, &m[..n]);
            }
            0x26 => {
                if p.len() >= 5 {
                    let start = get32(&p[1..5]);
                    let coded = p.len() >= 15;
                    let a = if coded {
                        u16::from_le_bytes([p[9], p[10]])
                    } else {
                        0
                    };
                    let b = if coded {
                        u16::from_le_bytes([p[11], p[12]])
                    } else {
                        0
                    };
                    if coded && !g6_known_values(a, b) {
                        io.log(&format!(
                            "sensor start refused: calibration values {a}/{b} are no sensor code's"
                        ));
                        self.session_reply_info(io, 0x27, 0x03, start, now);
                        return;
                    }
                    self.st.session_start = self.st.activated + i64::from(start);
                    self.st.warmup_done = self.st.session_start + g6_warmup(&self.st);
                    self.st.forced_state = 0;
                    self.st.start_mode = if coded {
                        CgmG6Start::Code as u8
                    } else {
                        CgmG6Start::NoCode as u8
                    };
                    self.st.initial_cals = if coded { 0 } else { 2 };
                    self.st.code_a = a;
                    self.st.code_b = b;
                    self.st.calibration = 0;
                    self.st.calibration_t = 0;
                    if !coded {
                        io.log(
                            "sensor session started without a code: two calibrations after warm-up",
                        );
                    } else {
                        let code_s = cstr_from_buf(&self.st.code);
                        if cgm_g6_code_values(code_s) == Some((a, b)) {
                            io.log(&format!(
                                "sensor session started with this sensor's code {code_s}"
                            ));
                        } else {
                            io.log(&format!(
                                "sensor session started with another sensor's code (values {a}/{b}; this sensor's is {code_s})"
                            ));
                        }
                    }
                    io.save(&self.st);
                    self.session_reply_info(io, 0x27, 0x01, start, now);
                }
            }
            0x28 => {
                if p.len() >= 5 {
                    self.st.session_start = 0;
                    g6_new_code(&mut self.st, io);
                    io.save(&self.st);
                    io.log(&format!(
                        "sensor session stopped; the next sensor's code is {}",
                        cstr_from_buf(&self.st.code)
                    ));
                    self.session_reply_info(io, 0x29, 0x01, get32(&p[1..5]), now);
                }
            }
            0x34 => {
                if p.len() >= 7 {
                    let g = u16::from_le_bytes([p[1], p[2]]);
                    let state = cgm_current_state(&self.st, now);
                    let result = if state == CGM_STATE_STOPPED {
                        0x0b
                    } else if state == CGM_STATE_WARMUP {
                        0x0e
                    } else if !(40..=400).contains(&g) {
                        0x08
                    } else {
                        self.st.calibration = g;
                        self.st.calibration_t =
                            (self.st.activated + i64::from(get32(&p[3..7]))) as u32;
                        self.st.glucose = g;
                        if self.st.start_mode == CgmG6Start::NoCode as u8
                            && self.st.initial_cals != 0
                        {
                            self.st.initial_cals -= 1;
                        }
                        let r = if self.st.start_mode == CgmG6Start::NoCode as u8
                            && self.st.initial_cals == 1
                        {
                            0x06
                        } else {
                            0x00
                        };
                        io.save(&self.st);
                        r
                    };
                    io.log(&format!("calibration {g} mg/dL: result 0x{result:02x}"));
                    let mut m = [0x35, 0x00, result, 0, 0];
                    let n = with_crc(&mut m, 3);
                    self.send(io, CgmChr::Control, &m[..n]);
                }
            }
            0x42 => {
                self.st.activated = now;
                self.st.session_start = 0;
                self.st.next_n = 0;
                self.st.n_hist = 0;
                self.st.delivered = 0;
                io.save(&self.st);
                io.log("transmitter reset");
                let mut m = [0x43, 0x00, 0, 0];
                let n = with_crc(&mut m, 2);
                self.send(io, CgmChr::Control, &m[..n]);
            }
            0x22 => {
                let mut m = [0u8; 12];
                let n = cgm_g6_battery_msg(&self.st, now, &mut m);
                self.send(io, CgmChr::Control, &m[..n]);
            }
            0x50 => {
                self.g6_backfill_request(io, p);
            }
            0x4a => {
                const TMPL: [u8; 17] = [
                    0x4b, 0x00, 0x01, 0x06, 0x05, 0x19, 0xdf, 0x29, 0x00, 0x00, 0x51, 0x00, 0x03,
                    0x70, 0x00, 0xf0, 0x00,
                ];
                let mut m = [0u8; 19];
                m[..17].copy_from_slice(&TMPL);
                let days = if self.st.anubis {
                    G6_LIFE_DAYS_ANUBIS
                } else {
                    G6_LIFE_DAYS
                };
                put16(&mut m[13..15], days);
                let n = with_crc(&mut m, 17);
                self.send(io, CgmChr::Control, &m[..n]);
            }
            0x09 => {
                io.disconnect();
            }
            other => {
                io.log(&format!("ignoring control opcode 0x{other:02x}"));
            }
        }
    }

    pub fn on_write(&mut self, io: &mut dyn CgmIo, chr: CgmChr, p: &[u8]) {
        let now = io.now();
        self.last_activity = now;
        if p.is_empty() {
            return;
        }
        io.debug(&format!(
            "rx chr {}: {:02x}... ({} bytes)",
            chr as u8,
            p[0],
            p.len()
        ));
        if chr == CgmChr::Auth {
            if p[0] == 0x01 && p.len() >= 9 && self.st.kind == CgmKind::G6 as u8 {
                let is_rx =
                    p.len() >= 10 && (p[9] == SLOT_RX || (p[9] == SLOT_ANUBIS && self.st.anubis));
                self.slot = if is_rx { SLOT_RX } else { SLOT_APP };
                self.slot_named = true;
                self.auth_push_at = 0;
                self.prev_delivered = if self.slot == SLOT_RX {
                    self.st.delivered_rx
                } else {
                    self.st.delivered
                };
                if let Some(r) = self.latest().copied() {
                    if r.seq == self.prev_delivered && io.now() < self.window_end {
                        io.log(&format!(
                            "slot {} already has reading {}: hanging up",
                            self.slot, r.seq
                        ));
                        self.pushed_seq = 0;
                        self.bounced = true;
                        self.bounces += 1;
                        if self.bounces >= 2 {
                            self.rx_until = now;
                        }
                        io.disconnect();
                        return;
                    }
                    if self.pushed_seq == r.seq {
                        self.delivered(io, &r);
                        self.pushed_seq = 0;
                    }
                }
                io.log(&format!(
                    "login on the {} slot",
                    if self.slot == SLOT_RX {
                        "receiver"
                    } else {
                        "phone app"
                    }
                ));
                let tok: [u8; 8] = p[1..9].try_into().unwrap();
                let id_s = cstr_from_buf(&self.st.id);
                let h = cgm_g6_hash(id_s, &tok);
                self.auth_value[0] = 0x03;
                self.auth_value[1..9].copy_from_slice(&h);
                io.random(&mut self.challenge);
                self.auth_value[9..17].copy_from_slice(&self.challenge);
                self.auth_len = 17;
                if self.auth_sub {
                    let av = self.auth_value;
                    self.send(io, CgmChr::Auth, &av);
                }
            } else if p[0] == 0x04 && p.len() >= 9 && self.auth_len == 17 {
                let id_s = cstr_from_buf(&self.st.id);
                let want = cgm_g6_hash(id_s, &self.challenge);
                self.authed = want == p[1..9];
                self.auth_value[0] = 0x05;
                self.auth_value[1] = if self.authed { 0x01 } else { 0x02 };
                self.auth_value[2] = if self.authed { 0x01 } else { 0x02 };
                self.auth_len = 3;
                io.log(&format!(
                    "app {} the G6 login",
                    if self.authed { "passed" } else { "failed" }
                ));
                if self.auth_sub {
                    let av = [self.auth_value[0], self.auth_value[1], self.auth_value[2]];
                    self.send(io, CgmChr::Auth, &av);
                }
            }
            return;
        }
        if chr != CgmChr::Control {
            return;
        }
        if self.st.kind == CgmKind::G6 as u8 {
            self.g6_control(io, p, now);
        } else if p[0] == 0x52 {
            const V: [u8; 15] = [
                0x52, 0x00, 0xc0, 0xd7, 0x0d, 0x00, 0x54, 0x06, 0x00, 0x02, 0x04, 0x04, 0xff, 0x0c,
                0x00,
            ];
            self.send(io, CgmChr::Control, &V);
        }
    }

    pub fn on_read(&mut self, io: &mut dyn CgmIo, chr: CgmChr, out: &mut [u8]) -> usize {
        self.last_activity = io.now();
        let n = self.auth_len as usize;
        if chr == CgmChr::Auth && n != 0 && n <= out.len() {
            out[..n].copy_from_slice(&self.auth_value[..n]);
            return n;
        }
        0
    }

    pub fn set_glucose(&mut self, io: &mut dyn CgmIo, glucose: u16, trend: i8) {
        self.st.glucose = glucose.clamp(40, 400);
        self.st.trend = trend;
        self.wave_t0 = -1;
        if self.st.pattern == CgmPattern::Person as u8 {
            self.st.person.g_milli = i64::from(self.st.glucose) * 1000;
            self.st.person.noise = 0;
            io.log(&format!(
                "the person's glucose set to {} mg/dL",
                self.st.glucose
            ));
        }
        io.save(&self.st);
    }

    pub fn set_state(&mut self, io: &mut dyn CgmIo, forced_state: u8) {
        self.st.forced_state = forced_state;
        io.save(&self.st);
    }

    pub fn force_advertise(&mut self, io: &mut dyn CgmIo) {
        self.force_until = io.now() + WINDOW;
        self.tick(io);
    }

    pub fn stop_advertise(&mut self, io: &mut dyn CgmIo) {
        let now = io.now();
        self.force_until = 0;
        self.window_end = now;
        self.rx_until = now;
        self.tick(io);
    }

    pub fn force_reading(&mut self, io: &mut dyn CgmIo) {
        let now = io.now();
        if self.st.kind == CgmKind::Off as u8 || self.st.kind == CgmKind::Air as u8 {
            return;
        }
        let n = self.latest().map_or(0, |r| r.seq);
        self.make_reading(io, n, now);
        let idx = self.st.n_hist as usize - 1;
        self.st.hist[idx].t = now as u32;
        if self.st.hist[idx].state == CGM_STATE_OK {
            let mut rnd = [0u8; 2];
            io.random(&mut rnd);
            let g = 40 + (u16::from_be_bytes(rnd) % 361);
            self.st.hist[idx].glucose = g;
            io.log(&format!(
                "forced reading {}: {} mg/dL",
                self.st.hist[idx].seq, g
            ));
        }
        self.bounces = 0;
        self.window_end = now + WINDOW;
        self.rx_until = self.window_end;
        self.force_until = 0;
        io.save(&self.st);
        if self.connected {
            io.disconnect();
        }
        self.tick(io);
    }

    pub fn set_signal_loss(&mut self, io: &mut dyn CgmIo, on: bool) {
        self.st.signal_loss = on;
        io.save(&self.st);
        if on && self.connected {
            io.disconnect();
        }
    }

    pub fn set_anubis(&mut self, io: &mut dyn CgmIo, on: bool) {
        let now = io.now();
        self.st.anubis = on;
        if self.st.kind == CgmKind::G6 as u8
            && self.st.session_start != 0
            && now < self.st.warmup_done
        {
            self.st.warmup_done = self.st.session_start + g6_warmup(&self.st);
        }
        io.save(&self.st);
        if self.connected {
            io.disconnect();
        }
        io.log(&format!(
            "transmitter is now {}",
            if on {
                "an Anubis (180 days, 50-minute warm-up)"
            } else {
                "stock (90 days, 2-hour warm-up)"
            }
        ));
    }

    pub fn set_battery(&mut self, io: &mut dyn CgmIo, level: CgmBattery) {
        self.st.battery = level as u8;
        io.save(&self.st);
        io.log(&format!(
            "battery set to {}",
            match level {
                CgmBattery::Normal => "normal",
                CgmBattery::Low => "low",
                CgmBattery::VeryLow => "very low",
            }
        ));
    }

    pub fn skip_warmup(&mut self, io: &mut dyn CgmIo) {
        let now = io.now();
        let left = self.st.warmup_done - now;
        if left <= 0 {
            return;
        }
        if self.st.kind == CgmKind::G7 as u8 {
            self.st.activated -= left;
            self.st.session_start = self.st.activated;
        } else {
            self.st.session_start -= left;
            if self.st.session_start < self.st.activated {
                self.st.activated = self.st.session_start;
            }
        }
        self.st.warmup_done = now;
        self.st.next_n = ((now - self.st.activated) / CGM_READING_INTERVAL) as u32;
        io.save(&self.st);
    }

    pub fn new_sensor(&mut self, io: &mut dyn CgmIo, kind: CgmKind, id: Option<&str>) {
        if self.connected {
            io.disconnect();
        }
        self.advertise(io, false);
        let mut fresh = cgm_state_fresh(kind, id, io.now(), io);
        fresh.glucose = if self.st.glucose != 0 {
            self.st.glucose
        } else {
            120
        };
        fresh.trend = self.st.trend;
        fresh.pattern = self.st.pattern;
        fresh.insulin_source = self.st.insulin_source;
        fresh.isf = self.st.isf;
        fresh.icr = self.st.icr;
        fresh.basal_need = self.st.basal_need;
        fresh.person = self.st.person;
        fresh.anubis = self.st.anubis;
        fresh.battery = self.st.battery;
        if kind == CgmKind::G6 {
            fresh.warmup_done = fresh.session_start + g6_warmup(&fresh);
        }
        self.st = fresh;
        io.save(&self.st);
        let name = cgm_name(&self.st);
        let label = match kind {
            CgmKind::G6 => "G6 transmitter",
            CgmKind::G7 => "G7 sensor",
            CgmKind::Air => "CareSens Air",
            CgmKind::Off => "(off)",
        };
        io.log(&format!("new {label}: {name}"));
    }

    pub fn set_pattern(
        &mut self,
        io: &mut dyn CgmIo,
        pattern: CgmPattern,
        source: CgmInsulin,
        isf: u16,
        icr: u16,
        basal_need: u16,
    ) {
        let start = pattern == CgmPattern::Person
            && (self.st.pattern != CgmPattern::Person as u8
                || self.st.person.minute == 0
                || self.st.insulin_source != source as u8);
        self.st.insulin_source = source as u8;
        self.st.isf = if isf != 0 {
            isf
        } else if self.st.isf != 0 {
            self.st.isf
        } else {
            45
        };
        self.st.icr = if icr != 0 {
            icr
        } else if self.st.icr != 0 {
            self.st.icr
        } else {
            10
        };
        self.st.basal_need = if basal_need != 0 {
            basal_need
        } else if self.st.basal_need != 0 {
            self.st.basal_need
        } else {
            80
        };
        self.st.pattern = pattern as u8;
        #[cfg(feature = "person")]
        if start {
            person::person_reset(self, io.now());
            io.log(&format!(
                "virtual person: {} insulin, ISF {}, ICR {}, basal {}.{:02} U/h",
                if source == CgmInsulin::Pump {
                    "the pump's"
                } else {
                    "their own"
                },
                self.st.isf,
                self.st.icr,
                self.st.basal_need / 100,
                self.st.basal_need % 100
            ));
        }
        #[cfg(not(feature = "person"))]
        let _ = start;
        io.save(&self.st);
    }

    pub fn eat(&mut self, io: &mut dyn CgmIo, grams: u16) {
        #[cfg(feature = "person")]
        if self.st.pattern == CgmPattern::Person as u8 {
            person::person_eat(self, io.now(), grams);
            io.log(&format!("the person eats {grams} g"));
            io.save(&self.st);
        }
        #[cfg(not(feature = "person"))]
        let _ = (io, grams);
    }

    pub fn exercise(&mut self, io: &mut dyn CgmIo, minutes: u16) {
        #[cfg(feature = "person")]
        if self.st.pattern == CgmPattern::Person as u8 {
            person::person_exercise(self, io.now(), minutes);
            io.log(&format!("the person exercises for {minutes} min"));
            io.save(&self.st);
        }
        #[cfg(not(feature = "person"))]
        let _ = (io, minutes);
    }

    pub fn person_glucose(&self) -> i32 {
        (self.st.person.g_milli / 1000) as i32
    }

    pub fn status_json(&self, io: &dyn CgmIo) -> String {
        let st = &self.st;
        let now = io.now();
        let name = cgm_name(st);
        let id = cstr_from_buf(&st.id);
        let code = if st.kind == CgmKind::G6 as u8 {
            cstr_from_buf(&st.code)
        } else {
            ""
        };
        let is_person = st.pattern == CgmPattern::Person as u8;

        #[cfg(feature = "person")]
        let (true_g, iob, iob_basal, next_meal, last_meal) = if is_person {
            (
                self.person_glucose(),
                f64::from(person::person_insulin_acting(self)),
                f64::from(person::person_insulin_basal(self)),
                person::person_next_meal(self, now),
                person::person_last_meal(self, now),
            )
        } else {
            (0, 0.0, 0.0, None, None)
        };
        #[cfg(not(feature = "person"))]
        let (true_g, iob, iob_basal, next_meal, last_meal): (
            i32,
            f64,
            f64,
            Option<(i64, u16, u8)>,
            Option<(i64, u16, u8)>,
        ) = {
            let _ = is_person;
            (0, 0.0, 0.0, None, None)
        };

        #[cfg(feature = "person")]
        let food_name = person::cgm_food_name;
        #[cfg(not(feature = "person"))]
        let food_name = |_: u8| "";

        let (next_t, next_g, next_f) =
            next_meal.map_or((0, 0, ""), |(t, g, f)| (t, g, food_name(f)));
        let (last_t, last_g, last_f) =
            last_meal.map_or((0, 0, ""), |(t, g, f)| (t, g, food_name(f)));

        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            "{{\"kind\":{},\"name\":\"{}\",\"id\":\"{}\",\"glucose\":{},\"trend\":{},\"state\":{},\
             \"forcedState\":{},\"signalLoss\":{},\"activated\":{},\"sessionStart\":{},\
             \"warmupDone\":{},\"connected\":{},\"advertising\":{},\"nextReading\":{},\"now\":{},\
             \"sensorCode\":\"{}\",\"startMode\":{},\"calsNeeded\":{},\
             \"anubis\":{},\"battery\":{},\"pattern\":{},\"insulinSource\":{},\"isf\":{},\"icr\":{},\"basalNeed\":{},\
             \"trueGlucose\":{},\"iob\":{:.2},\"iobBasal\":{:.2},\"nextMeal\":{},\"nextMealGrams\":{},\"nextFood\":\"{}\",\
             \"lastMeal\":{},\"lastMealGrams\":{},\"lastFood\":\"{}\"",
            st.kind,
            name,
            id,
            st.glucose,
            st.trend,
            cgm_current_state(st, now),
            st.forced_state,
            st.signal_loss,
            st.activated,
            st.session_start,
            st.warmup_done,
            self.connected,
            self.advertising,
            st.activated + i64::from(st.next_n) * CGM_READING_INTERVAL,
            now,
            code,
            st.start_mode,
            st.initial_cals,
            st.anubis,
            st.battery,
            st.pattern,
            st.insulin_source,
            st.isf,
            st.icr,
            st.basal_need,
            true_g,
            iob,
            iob_basal,
            next_t,
            next_g,
            next_f,
            last_t,
            last_g,
            last_f,
        );

        if let Some(r) = self.latest() {
            let trend_s = if r.glucose != 0 && r.trend != NO_TREND as i8 {
                format!("{}", r.trend)
            } else {
                String::from("null")
            };
            let prev = if st.n_hist >= 2 {
                Some(&st.hist[st.n_hist as usize - 2])
            } else {
                None
            };
            let delta_s = match prev {
                Some(p) if r.glucose != 0 && p.glucose != 0 && p.seq + 1 == r.seq => {
                    format!("{}", i32::from(r.glucose) - i32::from(p.glucose))
                }
                _ => String::from("null"),
            };
            let _ = write!(
                out,
                ",\"last\":{{\"seq\":{},\"t\":{},\"glucose\":{},\"state\":{},\"sent\":{},\"trend\":{},\"delta\":{}}}}}",
                r.seq,
                r.t,
                r.glucose,
                r.state,
                r.seq <= st.delivered,
                trend_s,
                delta_s,
            );
        } else {
            out.push_str(",\"last\":null}");
        }
        out
    }
}
