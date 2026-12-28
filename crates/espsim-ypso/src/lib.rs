//! A simulated YpsoPump matching `rockit-driver-ypso` (`docs/COMMAND-SPEC.md`).
//!
//! TEST EQUIPMENT ONLY: delivers nothing; reservoir and history are made up.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use espsim_crypto::{
    chacha20_rounds, chachapoly_open, chachapoly_seal, sha256, x25519, x25519_base,
};

const TBR_LONG_MAX: i32 = 500;
const TBR_LONG_MINUTES: i32 = 1440;
const TBR_SHORT_MAX: i32 = 500;
const TBR_SHORT_MINUTES: i32 = 1440;
const EPOCH_2000: i64 = 946_684_800;
const BOLUS_STEP: i32 = 5;
const KX_PT: usize = 76;
const KX_BLOB: usize = 116;

pub const YPSO_STATE_VERSION: u8 = 1;
pub const YPSO_EVENTS: usize = 160;
pub const YPSO_ALARMS: usize = 32;
pub const YPSO_PKT: usize = 20;
pub const YPSO_MSG_MAX: usize = 160;

// ATT status codes (§3.6).
pub mod status {
    pub const OK: u8 = 0x00;
    pub const INSUFFICIENT_AUTHORIZATION: u8 = 0x08;
    pub const VALUE_CORRUPT: u8 = 0x81;
    pub const VALUE_INVALID: u8 = 0x82;
    pub const INVALID_ID: u8 = 0x83;
    pub const ENTRY_INDEX_INVALID: u8 = 0x84;
    pub const INTERNAL_ERROR: u8 = 0x86;
    pub const COMMAND_FAILED: u8 = 0x87;
    pub const ENCRYPTION_FAILED: u8 = 0x8a;
    pub const COUNTER_ERROR: u8 = 0x8b;
}

// Event types.
mod ev {
    pub const BOLUS_DELAYED_RUNNING: u8 = 1;
    pub const BOLUS_IMMEDIATE: u8 = 2;
    pub const BOLUS_DELAYED: u8 = 3;
    pub const PRIMING_FINISHED: u8 = 4;
    pub const BASAL_A_CHANGED: u8 = 7;
    pub const TBR_RUNNING: u8 = 9;
    pub const TBR: u8 = 10;
    pub const DATE_CHANGED: u8 = 12;
    pub const TIME_CHANGED: u8 = 13;
    pub const PUMP_MODE_CHANGED: u8 = 14;
    pub const REWIND_FINISHED: u8 = 16;
    pub const BOLUS_COMBINED_RUNNING: u8 = 17;
    pub const BOLUS_COMBINED: u8 = 18;
    pub const BOLUS_IMMEDIATE_RUNNING: u8 = 19;
    pub const CANNULA_PRIMING_FINISHED: u8 = 25;
    pub const BOLUS_IMMEDIATE_ABORT: u8 = 29;
    pub const BOLUS_DELAYED_ABORT: u8 = 30;
    pub const BOLUS_COMBINED_ABORT: u8 = 31;
    pub const TBR_ABORT: u8 = 32;
}

mod alarm {
    pub const NO_CARTRIDGE: u8 = 103;
    pub const CARTRIDGE_EMPTY: u8 = 104;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum YpsoFw {
    V05 = 0,
    V35 = 1,
    V65 = 2,
    V03 = 3,
    V02 = 4,
}

impl YpsoFw {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::V35,
            2 => Self::V65,
            3 => Self::V03,
            4 => Self::V02,
            _ => Self::V05,
        }
    }

    pub const fn info(self) -> &'static YpsoFwInfo {
        &FW_TABLE[self as usize]
    }
}

#[derive(Debug, Clone, Copy)]
pub struct YpsoFwInfo {
    pub label: &'static str,
    pub pump_base: &'static str,
    pub master: &'static str,
    pub supervisor: &'static str,
    pub settings: &'static str,
    pub history: &'static str,
    pub control: &'static str,
    pub crypto: &'static str,
    pub has_control: bool,
    pub encrypted: bool,
    pub alt: bool,
    pub extended: bool,
    pub index_safevar: bool,
    pub status_len: u8,
    pub tbr_step: u8,
}

static FW_TABLE: [YpsoFwInfo; 5] = [
    YpsoFwInfo {
        label: "V05.02.03 (encrypted, the validated pump)",
        pump_base: "1.2",
        master: "V05.02.03",
        supervisor: "V01.02.03",
        settings: "1.7",
        history: "1.4",
        control: "1.4",
        crypto: "1.0",
        has_control: true,
        encrypted: true,
        alt: false,
        extended: true,
        index_safevar: true,
        status_len: 20,
        tbr_step: 1,
    },
    YpsoFwInfo {
        label: "V35.01.00 (encrypted, study firmware)",
        pump_base: "1.2",
        master: "V35.01.00",
        supervisor: "V01.02.03",
        settings: "1.7",
        history: "1.4",
        control: "1.4",
        crypto: "1.0",
        has_control: true,
        encrypted: true,
        alt: true,
        extended: true,
        index_safevar: true,
        status_len: 20,
        tbr_step: 1,
    },
    YpsoFwInfo {
        label: "V65.00.06 (OPN, clear text, Control 1.0)",
        pump_base: "1.1",
        master: "V65.00.06",
        supervisor: "V01.00.00",
        settings: "1.3",
        history: "1.1",
        control: "1.0",
        crypto: "",
        has_control: true,
        encrypted: false,
        alt: false,
        extended: false,
        index_safevar: false,
        status_len: 18,
        tbr_step: 1,
    },
    YpsoFwInfo {
        label: "V03.00.00 (OPN, clear text, Control 1.1)",
        pump_base: "1.1",
        master: "V03.00.00",
        supervisor: "V01.00.00",
        settings: "1.5",
        history: "1.1",
        control: "1.1",
        crypto: "",
        has_control: true,
        encrypted: false,
        alt: false,
        extended: false,
        index_safevar: false,
        status_len: 18,
        tbr_step: 1,
    },
    YpsoFwInfo {
        label: "V02.00.00 (baseline, no Control service)",
        pump_base: "1.0",
        master: "V02.00.00",
        supervisor: "V01.00.00",
        settings: "1.5",
        history: "1.1",
        control: "",
        crypto: "",
        has_control: false,
        encrypted: false,
        alt: false,
        extended: false,
        index_safevar: false,
        status_len: 18,
        tbr_step: 10,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum YpsoSvc {
    Base = 0,
    Settings,
    History,
    Control,
    Crypto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum YpsoChr {
    BaseVersion = 0,
    MasterVersion,
    SupervisorVersion,
    AuthPassword,
    PairingPasskey,
    SettingsVersion,
    SettingId,
    SettingValue,
    SettingIdAlt,
    SettingValueAlt,
    SystemDate,
    SystemTime,
    HistoryVersion,
    AlarmCount,
    AlarmIndex,
    AlarmValue,
    EventCount,
    EventIndex,
    EventValue,
    SystemCount,
    SystemIndex,
    SystemValue,
    ComplaintCount,
    ComplaintIndex,
    ComplaintValue,
    AlarmCountAlt,
    AlarmIndexAlt,
    AlarmValueAlt,
    EventCountAlt,
    EventIndexAlt,
    EventValueAlt,
    SystemCountAlt,
    SystemIndexAlt,
    SystemValueAlt,
    CounterId,
    CounterValue,
    ControlVersion,
    StartStopBolus,
    GetBolusStatus,
    StartStopTbr,
    GetSystemStatus,
    CryptoVersion,
    NewPublicKey,
    WriteChallenge,
    ExtendedRead,
}

#[derive(Debug, Clone, Copy)]
pub struct YpsoChrInfo {
    pub svc: YpsoSvc,
    pub uuid: &'static str,
    pub read: bool,
    pub write: bool,
    pub clear: bool,
}

static SVC_UUIDS: [&str; 5] = [
    "fb349b5f-8000-0080-0010-0000adde0000",
    "fb349b5f-8000-0080-0010-0000efbe0000",
    "fb349b5f-8000-0080-0010-0000dec00000",
    "fb349b5f-8000-0080-0010-0000feda0000",
    "fb349b5f-8000-0080-0010-0000feda0002",
];

const fn chr_info(
    svc: YpsoSvc,
    uuid: &'static str,
    read: bool,
    write: bool,
    clear: bool,
) -> YpsoChrInfo {
    YpsoChrInfo {
        svc,
        uuid,
        read,
        write,
        clear,
    }
}

static CHR_TABLE: [YpsoChrInfo; 45] = [
    chr_info(
        YpsoSvc::Base,
        "669a0c20-0008-969e-e211-fcbee23b7bc5",
        true,
        false,
        true,
    ),
    chr_info(
        YpsoSvc::Base,
        "669a0c20-0008-969e-e211-fcbeb0147bc5",
        true,
        false,
        true,
    ),
    chr_info(
        YpsoSvc::Base,
        "669a0c20-0008-969e-e211-fcbeb1147bc5",
        true,
        false,
        true,
    ),
    chr_info(
        YpsoSvc::Base,
        "669a0c20-0008-969e-e211-fcbeb2147bc5",
        false,
        true,
        true,
    ),
    chr_info(
        YpsoSvc::Base,
        "669a0c20-0008-969e-e211-fcbed63b7bc5",
        true,
        false,
        true,
    ),
    chr_info(
        YpsoSvc::Settings,
        "669a0c20-0008-969e-e211-fcbee33b7bc5",
        true,
        false,
        true,
    ),
    chr_info(
        YpsoSvc::Settings,
        "669a0c20-0008-969e-e211-fcbeb3147bc5",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::Settings,
        "669a0c20-0008-969e-e211-fcbeb4147bc5",
        true,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::Settings,
        "669a0c20-0008-969e-e211-fc16889221e6",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::Settings,
        "669a0c20-0008-969e-e211-fcbebd3b7bc5",
        true,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::Settings,
        "669a0c20-0008-969e-e211-fcbedc3b7bc5",
        true,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::Settings,
        "669a0c20-0008-969e-e211-fcbedd3b7bc5",
        true,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fcbee43b7bc5",
        true,
        false,
        true,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fcbec83b7bc5",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fcbec93b7bc5",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fcbeca3b7bc5",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fcbecb3b7bc5",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fcbecc3b7bc5",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fcbecd3b7bc5",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "86a5a431-d442-2c8d-304b-19ee355571fc",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "381ddce9-e934-b4ae-e345-eb87283db426",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "ae3022af-2ec8-bf88-e64c-da68c9a3891a",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "449753d3-3cc5-7594-ae4f-8d4efa2af4fd",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "db75669b-e6cc-f6a4-1f4b-0becaeb81f34",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "813a4e12-e1e2-47a0-2544-22664b3c9e62",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fc1688a021e6",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fc1688a121e6",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fc1688a221e6",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fc16889a21e6",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fc16889b21e6",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fc16889c21e6",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fc16889d21e6",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fc16889e21e6",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fc16889f21e6",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fcbece3b7bc5",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::History,
        "669a0c20-0008-969e-e211-fcbecf3b7bc5",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::Control,
        "669a0c20-0008-969e-e211-fcbee08b7bc5",
        true,
        false,
        true,
    ),
    chr_info(
        YpsoSvc::Control,
        "669a0c20-0008-969e-e211-fcbee18b7bc5",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::Control,
        "669a0c20-0008-969e-e211-fcbee28b7bc5",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::Control,
        "669a0c20-0008-969e-e211-fcbee38b7bc5",
        false,
        true,
        false,
    ),
    chr_info(
        YpsoSvc::Control,
        "669a0c20-0008-969e-e211-fcbee48b7bc5",
        true,
        false,
        false,
    ),
    chr_info(
        YpsoSvc::Crypto,
        "669a0c20-0008-969e-e211-fcff0000000c",
        true,
        false,
        true,
    ),
    chr_info(
        YpsoSvc::Crypto,
        "669a0c20-0008-969e-e211-fcff0000000a",
        true,
        false,
        true,
    ),
    chr_info(
        YpsoSvc::Crypto,
        "669a0c20-0008-969e-e211-fcff0000000b",
        false,
        true,
        true,
    ),
    chr_info(
        YpsoSvc::Crypto,
        "669a0c20-0008-969e-e211-fcff000000ff",
        true,
        false,
        true,
    ),
];

pub fn ypso_chr(c: YpsoChr) -> &'static YpsoChrInfo {
    &CHR_TABLE[c as usize]
}

pub fn ypso_svc_uuid(s: YpsoSvc) -> &'static str {
    SVC_UUIDS[s as usize]
}

pub fn ypso_has_svc(fw: YpsoFw, s: YpsoSvc) -> bool {
    let f = fw.info();
    match s {
        YpsoSvc::Control => f.has_control,
        YpsoSvc::Crypto => f.encrypted,
        _ => true,
    }
}

fn is_alt(c: YpsoChr) -> bool {
    let v = c as u8;
    c == YpsoChr::SettingIdAlt
        || c == YpsoChr::SettingValueAlt
        || (v >= YpsoChr::AlarmCountAlt as u8 && v <= YpsoChr::SystemValueAlt as u8)
}

pub fn ypso_has_chr(fw: YpsoFw, c: YpsoChr) -> bool {
    ypso_has_svc(fw, ypso_chr(c).svc) && (!is_alt(c) || fw.info().alt)
}

/// Convert UUID text to 16 bytes in little-endian NimBLE order.
pub fn ypso_uuid_le(text: &str) -> [u8; 16] {
    let mut be = [0u8; 16];
    let mut n = 0usize;
    for b in text.bytes() {
        if n >= 32 {
            break;
        }
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => continue,
        };
        if n.is_multiple_of(2) {
            be[n / 2] = v << 4;
        } else {
            be[n / 2] |= v;
        }
        n += 1;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = be[15 - i];
    }
    out
}

pub fn ypso_crc16(p: &[u8]) -> u16 {
    let mut crc = 0xffff_ffffu32;
    let padded = p.len().div_ceil(4) * 4;
    let mut i = 0;
    while i < padded {
        for k in 0..4 {
            let src = i + 3 - k;
            let b = if src < p.len() {
                p[src].reverse_bits()
            } else {
                0
            };
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        i += 4;
    }
    crc.reverse_bits() as u16
}

fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut x = [0u32; 16];
    x[0] = 0x6170_7865;
    x[1] = 0x3320_646e;
    x[2] = 0x7962_2d32;
    x[3] = 0x6b20_6574;
    for i in 0..8 {
        x[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
    }
    for i in 0..4 {
        x[12 + i] = u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap());
    }
    chacha20_rounds(&mut x);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[4 * i..4 * i + 4].copy_from_slice(&x[i].to_le_bytes());
        out[16 + 4 * i..20 + 4 * i].copy_from_slice(&x[12 + i].to_le_bytes());
    }
    out
}

fn xnonce(key: &[u8; 32], nonce: &[u8; 24]) -> ([u8; 32], [u8; 12]) {
    let sub = hchacha20(key, nonce[..16].try_into().unwrap());
    let mut n12 = [0u8; 12];
    n12[4..12].copy_from_slice(&nonce[16..24]);
    (sub, n12)
}

pub fn ypso_seal(
    key: &[u8; 32],
    p: &[u8],
    reboot: u32,
    counter: u64,
    nonce: &[u8; 24],
    out: &mut [u8],
) -> usize {
    let mut pt = [0u8; YPSO_MSG_MAX];
    let n = p.len();
    pt[..n].copy_from_slice(p);
    pt[n..n + 4].copy_from_slice(&reboot.to_le_bytes());
    pt[n + 4..n + 12].copy_from_slice(&counter.to_le_bytes());
    let (sub, n12) = xnonce(key, nonce);
    chachapoly_seal(&sub, &n12, &pt[..n + 12], out).expect("buffer large enough");
    out[n + 12 + 16..n + 12 + 16 + 24].copy_from_slice(nonce);
    n + 12 + 16 + 24
}

pub fn ypso_open(key: &[u8; 32], input: &[u8], out: &mut [u8]) -> Option<(usize, u32, u64)> {
    if input.len() < 52 || input.len() - 52 > YPSO_MSG_MAX {
        return None;
    }
    let nonce: &[u8; 24] = input[input.len() - 24..].try_into().ok()?;
    let ct_len = input.len() - 24;
    let (sub, n12) = xnonce(key, nonce);
    let pt_len = chachapoly_open(&sub, &n12, &input[..ct_len], out).ok()?;
    if pt_len < 12 {
        return None;
    }
    let len = pt_len - 12;
    let reboot = u32::from_le_bytes(out[len..len + 4].try_into().ok()?);
    let counter = u64::from_le_bytes(out[len + 4..len + 12].try_into().ok()?);
    Some((len, reboot, counter))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct YpsoEvent {
    pub t: u32,
    pub seq: u32,
    pub v: [u16; 3],
    pub ev_type: u8,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImmBolus {
    pub status: u8,
    pub seq: u32,
    pub total: i32,
    pub delivered: i32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlowBolus {
    pub status: u8,
    pub seq: u32,
    pub total: i32,
    pub delivered: i32,
    pub now_total: i32,
    pub now_delivered: i32,
    pub minutes: i32,
    pub start: i64,
}

#[derive(Debug, Clone)]
pub struct YpsoState {
    pub version: u8,
    pub fw: YpsoFw,
    pub serial: u32,
    pub key: [u8; 32],
    pub password: [u8; 16],
    pub reboot: u32,
    pub read_counter: u64,
    pub write_counter: u64,
    pub clock_offset: i64,
    pub reservoir: i32,
    pub battery: u8,
    pub suspended: bool,
    pub profile: u8,
    pub basal_a: [i32; 24],
    pub basal_b: [i32; 24],
    pub tbr_percent: i32,
    pub tbr_minutes: i32,
    pub tbr_start: i64,
    pub bolus_seq: u32,
    pub imm: ImmBolus,
    pub slow: SlowBolus,
    pub milli_hundredths: i32,
    pub event_seq: u32,
    pub delivered_total: u32,
    pub n_events: u16,
    pub events: [YpsoEvent; YPSO_EVENTS],
    pub server_priv: [u8; 32],
    pub kx_counter: u64,
    pub tbr_seq: u32,
    pub alarm_seq: u32,
    pub n_alarms: u16,
    pub alarms: [YpsoEvent; YPSO_ALARMS],
}

impl YpsoState {
    pub fn fresh(fw: YpsoFw, rng: &mut dyn FnMut(&mut [u8])) -> Self {
        let mut r = [0u8; 4];
        rng(&mut r);
        let serial = 10_000_000 + u32::from_le_bytes(r) % 0x100_0000;
        let mut key = [0u8; 32];
        rng(&mut key);
        let mut password = [0u8; 16];
        rng(&mut password);
        rng(&mut r);
        let reboot = 1 + u32::from(r[0]) % 20;
        let read_counter = 1000 + u64::from(u32::from_le_bytes(r) >> 8) % 100_000;
        let mut server_priv = [0u8; 32];
        rng(&mut server_priv);

        Self {
            version: YPSO_STATE_VERSION,
            fw,
            serial,
            key,
            password,
            reboot,
            read_counter,
            write_counter: 0,
            clock_offset: 0,
            reservoir: 16_000,
            battery: 5,
            suspended: false,
            profile: 3,
            basal_a: [80; 24],
            basal_b: [50; 24],
            tbr_percent: 100,
            tbr_minutes: 0,
            tbr_start: 0,
            bolus_seq: 0,
            imm: ImmBolus::default(),
            slow: SlowBolus::default(),
            milli_hundredths: 0,
            event_seq: 0,
            delivered_total: 0,
            n_events: 0,
            events: [YpsoEvent::default(); YPSO_EVENTS],
            server_priv,
            kx_counter: 0,
            tbr_seq: 0,
            alarm_seq: 0,
            n_alarms: 0,
            alarms: [YpsoEvent::default(); YPSO_ALARMS],
        }
    }
}

pub fn ypso_name(st: &YpsoState) -> String {
    format!("YpsoPump_{:08}", st.serial)
}

pub fn ypso_ble_address(serial: u32) -> Option<[u8; 6]> {
    if serial < 10_000_000 || serial - 10_000_000 > 0xFF_FFFF {
        return None;
    }
    let low = serial - 10_000_000;
    Some([
        0xEC,
        0x2A,
        0xF0,
        (low >> 16) as u8,
        (low >> 8) as u8,
        low as u8,
    ])
}

fn pump_private(st: &YpsoState) -> [u8; 32] {
    let mut input = [0u8; 36];
    input[..16].copy_from_slice(b"esp-sim ypso x25");
    input[16..32].copy_from_slice(&st.password);
    input[32..36].copy_from_slice(&st.serial.to_le_bytes());
    sha256(&input)
}

fn x25519_hchacha(priv_key: &[u8; 32], pub_key: &[u8; 32]) -> [u8; 32] {
    let shared = x25519(priv_key, pub_key);
    hchacha20(&shared, &[0u8; 16])
}

pub fn ypso_pump_public(st: &YpsoState) -> [u8; 32] {
    let priv_key = pump_private(st);
    x25519_base(&priv_key)
}

pub trait YpsoIo {
    fn now(&self) -> i64;
    fn utc_offset(&self) -> i32 {
        0
    }
    fn save(&mut self, _st: &YpsoState) {}
    fn log(&mut self, _msg: &str) {}
    fn random(&mut self, out: &mut [u8]);
}

pub struct YpsoPump {
    pub st: YpsoState,
    pub connected: bool,
    pub authorized: bool,
    pub open: bool,
    setting_id: i32,
    counter_id: i32,
    index: [i32; 4],
    rx_chr: YpsoChr,
    rx: [u8; YPSO_MSG_MAX],
    rx_len: usize,
    rx_next: u8,
    tx: [u8; YPSO_MSG_MAX + 16],
    tx_len: usize,
    tx_off: usize,
    tx_frame: u8,
    tx_frames: u8,
    challenge: [u8; 32],
    challenge_set: bool,
    last_tick: i64,
    last_save: i64,
    dirty: bool,
    ran_dry: bool,
}

fn put_safevar(out: &mut [u8], v: i32) {
    let u = v as u32;
    out[0..4].copy_from_slice(&u.to_le_bytes());
    out[4..8].copy_from_slice(&(!u).to_le_bytes());
}

fn get_safevar(p: &[u8]) -> Option<i32> {
    if p.len() < 8 {
        return None;
    }
    let u = u32::from_le_bytes(p[0..4].try_into().ok()?);
    let c = u32::from_le_bytes(p[4..8].try_into().ok()?);
    if c == !u {
        Some(u as i32)
    } else {
        None
    }
}

fn days_from_civil(mut y: i64, m: i64, d: i64) -> i64 {
    y -= i64::from(m <= 2);
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(mut z: i64) -> (i64, i64, i64) {
    z += 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

fn log_of(c: YpsoChr) -> Option<(usize, u8)> {
    let pair = match c {
        YpsoChr::EventCount | YpsoChr::EventCountAlt => (0, 0),
        YpsoChr::EventIndex | YpsoChr::EventIndexAlt => (0, 1),
        YpsoChr::EventValue | YpsoChr::EventValueAlt => (0, 2),
        YpsoChr::AlarmCount | YpsoChr::AlarmCountAlt => (1, 0),
        YpsoChr::AlarmIndex | YpsoChr::AlarmIndexAlt => (1, 1),
        YpsoChr::AlarmValue | YpsoChr::AlarmValueAlt => (1, 2),
        YpsoChr::SystemCount | YpsoChr::SystemCountAlt => (2, 0),
        YpsoChr::SystemIndex | YpsoChr::SystemIndexAlt => (2, 1),
        YpsoChr::SystemValue | YpsoChr::SystemValueAlt => (2, 2),
        YpsoChr::ComplaintCount => (3, 0),
        YpsoChr::ComplaintIndex => (3, 1),
        YpsoChr::ComplaintValue => (3, 2),
        _ => return None,
    };
    Some(pair)
}

fn entry_bytes(e: &YpsoEvent, index: u16, out: &mut [u8]) {
    out[0..4].copy_from_slice(&e.t.to_le_bytes());
    out[4] = e.ev_type;
    out[5..7].copy_from_slice(&e.v[0].to_le_bytes());
    out[7..9].copy_from_slice(&e.v[1].to_le_bytes());
    out[9..11].copy_from_slice(&e.v[2].to_le_bytes());
    out[11..15].copy_from_slice(&e.seq.to_le_bytes());
    out[15..17].copy_from_slice(&index.to_le_bytes());
    let crc = ypso_crc16(&out[..17]);
    out[17..19].copy_from_slice(&crc.to_le_bytes());
}

impl YpsoPump {
    pub fn new(mut st: YpsoState, io: &mut dyn YpsoIo) -> Self {
        let mut dirty = false;
        if st.server_priv == [0u8; 32] {
            io.random(&mut st.server_priv);
            dirty = true;
        }
        Self {
            st,
            connected: false,
            authorized: false,
            open: false,
            setting_id: -1,
            counter_id: -1,
            index: [0; 4],
            rx_chr: YpsoChr::BaseVersion,
            rx: [0; YPSO_MSG_MAX],
            rx_len: 0,
            rx_next: 1,
            tx: [0; YPSO_MSG_MAX + 16],
            tx_len: 0,
            tx_off: 0,
            tx_frame: 0,
            tx_frames: 0,
            challenge: [0; 32],
            challenge_set: false,
            last_tick: io.now(),
            last_save: 0,
            dirty,
            ran_dry: false,
        }
    }

    fn save(&mut self, io: &mut dyn YpsoIo) {
        self.dirty = false;
        io.save(&self.st);
    }

    fn pump_now(&self, io: &dyn YpsoIo) -> i64 {
        io.now() + i64::from(io.utc_offset()) + self.st.clock_offset
    }

    fn pump_t2000(&self, io: &dyn YpsoIo) -> u32 {
        let t = self.pump_now(io) - EPOCH_2000;
        if t > 0 {
            t as u32
        } else {
            0
        }
    }

    fn pump_hour(&self, io: &dyn YpsoIo) -> usize {
        let t = self.pump_now(io);
        ((((t % 86400) + 86400) % 86400) / 3600) as usize
    }

    fn basal_now(&self, io: &dyn YpsoIo) -> i32 {
        if self.st.suspended || self.st.reservoir <= 0 {
            return 0;
        }
        let h = self.pump_hour(io);
        let rate = if self.st.profile == 3 {
            self.st.basal_a[h]
        } else {
            self.st.basal_b[h]
        };
        if self.st.tbr_percent == 100 {
            rate
        } else {
            rate * self.st.tbr_percent / 100
        }
    }

    fn take(&mut self, hundredths: i32) {
        self.st.delivered_total = self.st.delivered_total.wrapping_add(hundredths as u32);
        if self.st.reservoir > 0 {
            self.st.reservoir = if self.st.reservoir > hundredths {
                self.st.reservoir - hundredths
            } else {
                0
            };
            self.ran_dry |= self.st.reservoir == 0;
        }
    }

    fn record_event(&mut self, io: &dyn YpsoIo, ev_type: u8, a: u16, b: u16, c: u16) -> u32 {
        if usize::from(self.st.n_events) == YPSO_EVENTS {
            self.st.events.copy_within(1..YPSO_EVENTS, 0);
            self.st.n_events -= 1;
        }
        let idx = usize::from(self.st.n_events);
        self.st.n_events += 1;
        self.st.event_seq = self.st.event_seq.wrapping_add(1);
        let seq = self.st.event_seq;
        self.st.events[idx] = YpsoEvent {
            t: self.pump_t2000(io),
            seq,
            v: [a, b, c],
            ev_type,
        };
        self.dirty = true;
        seq
    }

    fn log_alarm(&mut self, io: &dyn YpsoIo, al_type: u8) {
        if usize::from(self.st.n_alarms) == YPSO_ALARMS {
            self.st.alarms.copy_within(1..YPSO_ALARMS, 0);
            self.st.n_alarms -= 1;
        }
        let idx = usize::from(self.st.n_alarms);
        self.st.n_alarms += 1;
        self.st.alarm_seq = self.st.alarm_seq.wrapping_add(1);
        self.st.alarms[idx] = YpsoEvent {
            t: self.pump_t2000(io),
            seq: self.st.alarm_seq,
            v: [0; 3],
            ev_type: al_type,
        };
        self.dirty = true;
    }

    fn finish_event(&mut self, io: &dyn YpsoIo, seq: u32, ev_type: u8, a: u16, b: u16, c: u16) {
        if seq != 0 {
            for i in (0..usize::from(self.st.n_events)).rev() {
                if self.st.events[i].seq == seq {
                    self.st.events[i].ev_type = ev_type;
                    self.st.events[i].v = [a, b, c];
                    self.dirty = true;
                    return;
                }
            }
        }
        self.record_event(io, ev_type, a, b, c);
    }

    fn end_immediate(&mut self, io: &mut dyn YpsoIo, aborted: bool) {
        self.st.imm.status = 4;
        let seq = self.st.imm.seq;
        let del = self.st.imm.delivered;
        self.finish_event(
            io,
            seq,
            if aborted {
                ev::BOLUS_IMMEDIATE_ABORT
            } else {
                ev::BOLUS_IMMEDIATE
            },
            del as u16,
            0,
            0,
        );
        io.log(&format!(
            "bolus {}: {}.{:02} U",
            if aborted { "stopped" } else { "done" },
            del / 100,
            del % 100
        ));
        if aborted {
            self.st.imm.total = del;
        }
    }

    fn end_slow(&mut self, io: &mut dyn YpsoIo, aborted: bool) {
        let combo = self.st.slow.now_total > 0;
        let total = self.st.slow.delivered + self.st.slow.now_delivered;
        let minutes = ((io.now() - self.st.slow.start) / 60) as i32;
        let seq = self.st.slow.seq;
        let now_del = self.st.slow.now_delivered;
        let dur = if aborted {
            minutes
        } else {
            self.st.slow.minutes
        };
        if combo {
            self.finish_event(
                io,
                seq,
                if aborted {
                    ev::BOLUS_COMBINED_ABORT
                } else {
                    ev::BOLUS_COMBINED
                },
                total as u16,
                now_del as u16,
                dur as u16,
            );
        } else {
            self.finish_event(
                io,
                seq,
                if aborted {
                    ev::BOLUS_DELAYED_ABORT
                } else {
                    ev::BOLUS_DELAYED
                },
                total as u16,
                dur as u16,
                0,
            );
        }
        io.log(&format!(
            "extended bolus {}: {}.{:02} U",
            if aborted { "stopped" } else { "done" },
            total / 100,
            total % 100
        ));
        self.st.slow = SlowBolus::default();
    }

    fn end_tbr(&mut self, io: &mut dyn YpsoIo, aborted: bool) {
        let ran = ((io.now() - self.st.tbr_start) / 60) as i32;
        let seq = self.st.tbr_seq;
        let pct = self.st.tbr_percent;
        let dur = if aborted { ran } else { self.st.tbr_minutes };
        self.finish_event(
            io,
            seq,
            if aborted { ev::TBR_ABORT } else { ev::TBR },
            pct as u16,
            dur as u16,
            0,
        );
        self.st.tbr_seq = 0;
        io.log(&format!(
            "temp basal {}% {}",
            pct,
            if aborted { "cancelled" } else { "ended" }
        ));
        self.st.tbr_percent = 100;
        self.st.tbr_minutes = 0;
        self.st.tbr_start = 0;
    }

    pub fn tick(&mut self, io: &mut dyn YpsoIo) {
        let now = io.now();
        let mut dt = now - self.last_tick;
        if dt == 0 {
            return;
        }
        if !(0..=60).contains(&dt) {
            dt = 1;
        }
        self.last_tick = now;

        for _ in 0..dt {
            self.st.milli_hundredths += self.basal_now(io) * 1000 / 3600;
            if self.st.milli_hundredths >= 1000 {
                let take_u = self.st.milli_hundredths / 1000;
                self.take(take_u);
                self.st.milli_hundredths %= 1000;
            }
            if self.st.imm.status == 1 {
                let step = (self.st.imm.total - self.st.imm.delivered).min(BOLUS_STEP);
                self.st.imm.delivered += step;
                self.take(step);
                if self.st.imm.delivered >= self.st.imm.total {
                    self.end_immediate(io, false);
                }
            }
            if self.st.slow.seq != 0 {
                if self.st.slow.now_delivered < self.st.slow.now_total {
                    let left = self.st.slow.now_total - self.st.slow.now_delivered;
                    let step = left.min(BOLUS_STEP);
                    self.st.slow.now_delivered += step;
                    self.take(step);
                }
                let el = now - self.st.slow.start;
                let total_s = i64::from(self.st.slow.minutes) * 60;
                let due = if el >= total_s {
                    self.st.slow.total
                } else {
                    (i64::from(self.st.slow.total) * el / total_s) as i32
                };
                if due > self.st.slow.delivered {
                    self.take(due - self.st.slow.delivered);
                    self.st.slow.delivered = due;
                }
                if self.st.slow.delivered >= self.st.slow.total
                    && self.st.slow.now_delivered >= self.st.slow.now_total
                {
                    self.end_slow(io, false);
                }
            }
        }

        if self.st.tbr_percent != 100
            && now - self.st.tbr_start >= i64::from(self.st.tbr_minutes) * 60
        {
            self.end_tbr(io, false);
        }
        if self.ran_dry {
            self.ran_dry = false;
            self.log_alarm(io, alarm::CARTRIDGE_EMPTY);
            io.log("cartridge empty: the pump stops");
            self.set_suspended(true, io);
        }
        if self.dirty || now - self.last_save >= 60 {
            self.last_save = now;
            self.save(io);
        }
    }

    pub fn on_connect(&mut self, io: &mut dyn YpsoIo) {
        self.connected = true;
        self.authorized = false;
        self.setting_id = -1;
        self.counter_id = -1;
        self.index = [0; 4];
        self.rx_len = 0;
        self.tx_len = 0;
        self.tx_off = 0;
        self.rx_next = 1;
        io.log("phone connected");
    }

    pub fn on_disconnect(&mut self, io: &mut dyn YpsoIo) {
        self.connected = false;
        self.authorized = false;
        if self.dirty {
            self.save(io);
        }
        io.log("phone disconnected");
    }

    fn version_string(&self, c: YpsoChr) -> Option<&'static str> {
        let f = self.st.fw.info();
        match c {
            YpsoChr::BaseVersion => Some(f.pump_base),
            YpsoChr::MasterVersion => Some(f.master),
            YpsoChr::SupervisorVersion => Some(f.supervisor),
            YpsoChr::SettingsVersion => Some(f.settings),
            YpsoChr::HistoryVersion => Some(f.history),
            YpsoChr::ControlVersion => Some(f.control),
            YpsoChr::CryptoVersion => Some(f.crypto),
            _ => None,
        }
    }

    fn log_count(&self, lg: usize) -> i32 {
        match lg {
            0 => i32::from(self.st.n_events),
            1 => i32::from(self.st.n_alarms),
            _ => 0,
        }
    }

    fn setting_get(&self, id: i32) -> Option<i32> {
        if (14..=37).contains(&id) {
            Some(self.st.basal_a[(id - 14) as usize])
        } else if (38..=61).contains(&id) {
            Some(self.st.basal_b[(id - 38) as usize])
        } else {
            match id {
                1 => Some(i32::from(self.st.profile)),
                2 => Some(if self.st.suspended { 3 } else { 10 }),
                3 => Some(10),
                5 => Some(1460),
                62 => Some((self.st.serial & 0xffff) as i32),
                63 => Some((self.st.serial >> 16) as i32),
                64 => Some((self.st.event_seq & 0xffff) as i32),
                65 => Some((self.st.event_seq >> 16) as i32),
                112 => Some(2500),
                113 => Some(1000),
                114 => Some(2),
                115 => Some(4000),
                116 => Some(TBR_LONG_MAX),
                117 => Some(TBR_LONG_MINUTES),
                118 => Some(TBR_SHORT_MAX),
                119 => Some(TBR_SHORT_MINUTES),
                120 => Some(1),
                _ => None,
            }
        }
    }

    fn setting_set(&mut self, id: i32, v: i32, io: &dyn YpsoIo) -> u8 {
        if (14..=61).contains(&id) {
            if !(0..=4000).contains(&v) {
                return status::VALUE_INVALID;
            }
            let (old, ev_type) = if id <= 37 {
                let idx = (id - 14) as usize;
                let old = self.st.basal_a[idx];
                self.st.basal_a[idx] = v;
                (old, ev::BASAL_A_CHANGED)
            } else {
                let idx = (id - 38) as usize;
                let old = self.st.basal_b[idx];
                self.st.basal_b[idx] = v;
                (old, ev::BASAL_A_CHANGED + 1)
            };
            if old != v {
                self.record_event(io, ev_type, ((id - 14) % 24) as u16, v as u16, old as u16);
            }
            return status::OK;
        }
        if id == 1 {
            if v != 3 && v != 4 {
                return status::VALUE_INVALID;
            }
            self.st.profile = v as u8;
            self.dirty = true;
            return status::OK;
        }
        if self.setting_get(id).is_some() {
            status::VALUE_INVALID
        } else {
            status::INVALID_ID
        }
    }

    fn system_status(&self, io: &dyn YpsoIo, out: &mut [u8]) -> usize {
        let f = self.st.fw.info();
        out[..20].fill(0);
        out[0] = if self.st.suspended { 0x03 } else { 0x0a };
        out[1..5].copy_from_slice(&(self.st.reservoir as u32).to_le_bytes());
        out[5] = self.st.battery;
        let h = self.pump_hour(io);
        let rate = if self.st.profile == 3 {
            self.st.basal_a[h]
        } else {
            self.st.basal_b[h]
        };
        let shown = if self.st.suspended { 0 } else { rate };
        out[6..10].copy_from_slice(&(shown as u32).to_le_bytes());
        out[10..14].copy_from_slice(&(self.st.tbr_percent as u32).to_le_bytes());
        let left = if self.st.tbr_percent != 100 {
            let el = io.now() - self.st.tbr_start;
            (self.st.tbr_minutes - (el / 60) as i32).max(0)
        } else {
            0
        };
        out[14..18].copy_from_slice(&(left as u32).to_le_bytes());
        if f.status_len == 20 {
            let crc = ypso_crc16(&out[..18]);
            out[18..20].copy_from_slice(&crc.to_le_bytes());
        }
        usize::from(f.status_len)
    }

    fn bolus_status(&self, io: &dyn YpsoIo, out: &mut [u8]) -> usize {
        if !self.st.fw.info().extended {
            out[0] = self.st.imm.status;
            out[1..5].copy_from_slice(&(self.st.imm.delivered as u32).to_le_bytes());
            out[5..9].copy_from_slice(&(self.st.imm.total as u32).to_le_bytes());
            out[9..13].copy_from_slice(&self.st.imm.seq.to_le_bytes());
            return 13;
        }
        out[..44].fill(0);
        out[0] = self.st.imm.status;
        out[1..5].copy_from_slice(&self.st.imm.seq.to_le_bytes());
        out[5..9].copy_from_slice(&(self.st.imm.delivered as u32).to_le_bytes());
        out[9..13].copy_from_slice(&(self.st.imm.total as u32).to_le_bytes());
        out[13] = self.st.slow.status;
        out[14..18].copy_from_slice(&self.st.slow.seq.to_le_bytes());
        out[18..22].copy_from_slice(&(self.st.slow.delivered as u32).to_le_bytes());
        out[22..26].copy_from_slice(&(self.st.slow.total as u32).to_le_bytes());
        out[26..30].copy_from_slice(&(self.st.slow.now_delivered as u32).to_le_bytes());
        out[30..34].copy_from_slice(&(self.st.slow.now_total as u32).to_le_bytes());
        let el = if self.st.slow.seq != 0 {
            ((io.now() - self.st.slow.start) / 60) as i32
        } else {
            0
        };
        out[34..38].copy_from_slice(&(el.min(self.st.slow.minutes) as u32).to_le_bytes());
        out[38..42].copy_from_slice(&(self.st.slow.minutes as u32).to_le_bytes());
        let crc = ypso_crc16(&out[..42]);
        out[42..44].copy_from_slice(&crc.to_le_bytes());
        44
    }

    fn start_bolus(
        &mut self,
        total: i32,
        minutes: i32,
        now_part: i32,
        btype: u8,
        io: &mut dyn YpsoIo,
    ) -> u8 {
        if btype == 0x01 {
            if total == 0 {
                if self.st.imm.status == 1 {
                    self.end_immediate(io, true);
                }
                return status::OK;
            }
            if self.st.suspended || self.st.imm.status == 1 || self.st.reservoir < total {
                return status::COMMAND_FAILED;
            }
            if !(10..=2500).contains(&total) {
                return status::VALUE_INVALID;
            }
            self.st.imm.status = 1;
            self.st.imm.seq =
                self.record_event(io, ev::BOLUS_IMMEDIATE_RUNNING, total as u16, 0, 0);
            self.st.imm.total = total;
            self.st.imm.delivered = 0;
            io.log(&format!("bolus {}.{:02} U", total / 100, total % 100));
            self.dirty = true;
            return status::OK;
        }
        if btype == 0x02 {
            if total == 0 {
                if self.st.slow.seq != 0 {
                    self.end_slow(io, true);
                }
                return status::OK;
            }
            if self.st.suspended || self.st.slow.seq != 0 || self.st.reservoir < total {
                return status::COMMAND_FAILED;
            }
            if !(10..=2500).contains(&total)
                || !(15..=720).contains(&minutes)
                || now_part < 0
                || now_part > total - 10
            {
                return status::VALUE_INVALID;
            }
            self.st.slow.status = 1;
            self.st.slow.seq = if now_part > 0 {
                self.record_event(
                    io,
                    ev::BOLUS_COMBINED_RUNNING,
                    total as u16,
                    now_part as u16,
                    minutes as u16,
                )
            } else {
                self.record_event(
                    io,
                    ev::BOLUS_DELAYED_RUNNING,
                    total as u16,
                    minutes as u16,
                    0,
                )
            };
            self.st.slow.total = total - now_part;
            self.st.slow.delivered = 0;
            self.st.slow.now_total = now_part;
            self.st.slow.now_delivered = 0;
            self.st.slow.minutes = minutes;
            self.st.slow.start = io.now();
            io.log(&format!(
                "extended bolus {}.{:02} U over {} min",
                total / 100,
                total % 100,
                minutes
            ));
            self.dirty = true;
            return status::OK;
        }
        status::VALUE_INVALID
    }

    fn set_tbr(&mut self, percent: i32, minutes: i32, io: &mut dyn YpsoIo) -> u8 {
        if percent == 100 {
            if self.st.tbr_percent != 100 {
                self.end_tbr(io, true);
            }
            return status::OK;
        }
        if self.st.suspended {
            return status::COMMAND_FAILED;
        }
        if self.st.tbr_percent != 100 {
            return status::INTERNAL_ERROR;
        }
        let step = i32::from(self.st.fw.info().tbr_step);
        let longest = if percent <= TBR_LONG_MAX {
            TBR_LONG_MINUTES
        } else {
            TBR_SHORT_MINUTES
        };
        let max_pct = TBR_LONG_MAX.max(TBR_SHORT_MAX);
        if percent < 0
            || percent > max_pct
            || percent % step != 0
            || minutes < 15
            || minutes > longest
            || minutes % 15 != 0
        {
            io.log(&format!(
                "temp basal {percent}% for {minutes} min refused: off the pump's steps or limits"
            ));
            return status::VALUE_INVALID;
        }
        self.st.tbr_percent = percent;
        self.st.tbr_minutes = minutes;
        self.st.tbr_start = io.now();
        self.st.tbr_seq = self.record_event(io, ev::TBR_RUNNING, percent as u16, minutes as u16, 0);
        io.log(&format!("temp basal {percent}% for {minutes} min"));
        self.dirty = true;
        status::OK
    }

    fn set_clock(&mut self, is_date: bool, p: &[u8], io: &dyn YpsoIo) -> u8 {
        let cur = self.pump_now(io);
        let mut day = if cur >= 0 {
            cur / 86400
        } else {
            (cur - 86_399) / 86400
        };
        let mut sec = cur - day * 86400;
        if is_date {
            if p.len() != 4 {
                return status::VALUE_INVALID;
            }
            let ny = i64::from(u16::from_le_bytes([p[0], p[1]]));
            let nm = i64::from(p[2]);
            let nd = i64::from(p[3]);
            if !(2000..=2099).contains(&ny) || !(1..=12).contains(&nm) || !(1..=31).contains(&nd) {
                return status::VALUE_INVALID;
            }
            day = days_from_civil(ny, nm, nd);
            self.record_event(
                io,
                ev::DATE_CHANGED,
                nd as u16,
                nm as u16,
                (ny - 2000) as u16,
            );
        } else {
            if p.len() != 3 || p[0] > 23 || p[1] > 59 || p[2] > 59 {
                return status::VALUE_INVALID;
            }
            sec = i64::from(p[0]) * 3600 + i64::from(p[1]) * 60 + i64::from(p[2]);
            self.record_event(
                io,
                ev::TIME_CHANGED,
                u16::from(p[0]),
                u16::from(p[1]),
                u16::from(p[2]),
            );
        }
        self.st.clock_offset += day * 86400 + sec - cur;
        status::OK
    }

    pub fn clock_to_local(&mut self, io: &mut dyn YpsoIo) -> bool {
        let now = io.now();
        let local = now + i64::from(io.utc_offset());
        let cur = self.pump_now(io);
        let diff = local - cur;
        if (-59..=59).contains(&diff) {
            return false;
        }
        let day = if local >= 0 {
            local / 86400
        } else {
            (local - 86_399) / 86400
        };
        let sec = local - day * 86400;
        let (yr, mo, dd) = civil_from_days(day);
        let yr_b = (yr as u16).to_le_bytes();
        self.set_clock(true, &[yr_b[0], yr_b[1], mo as u8, dd as u8], io);
        self.set_clock(
            false,
            &[(sec / 3600) as u8, (sec / 60 % 60) as u8, (sec % 60) as u8],
            io,
        );
        self.st.clock_offset = 0;
        io.log(&format!(
            "pump clock set to local time {:04}-{:02}-{:02} {:02}:{:02} (it was {} min out)",
            yr,
            mo,
            dd,
            sec / 3600,
            sec / 60 % 60,
            diff / 60
        ));
        self.save(io);
        true
    }

    fn key_exchange(&mut self, blob: &[u8], io: &mut dyn YpsoIo) -> u8 {
        if blob.len() != KX_BLOB || !self.challenge_set {
            io.log(if blob.len() != KX_BLOB {
                "key exchange refused: the blob's length is wrong"
            } else {
                "key exchange refused: no offer was read"
            });
            return status::ENCRYPTION_FAILED;
        }
        let priv_key = pump_private(&self.st);
        let server_pub = x25519_base(&self.st.server_priv);
        let ks = x25519_hchacha(&priv_key, &server_pub);
        let nonce: &[u8; 24] = blob[KX_PT + 16..].try_into().unwrap();
        let (sub, n12) = xnonce(&ks, nonce);
        let mut pt = [0u8; KX_PT];
        if chachapoly_open(&sub, &n12, &blob[..KX_PT + 16], &mut pt).is_err()
            || pt[..32] != self.challenge
        {
            io.log("key exchange refused: bad blob or wrong challenge");
            return status::ENCRYPTION_FAILED;
        }
        let ttl = u32::from_le_bytes(pt[32..36].try_into().unwrap());
        let counter = u64::from_le_bytes(pt[68..76].try_into().unwrap());
        if counter <= self.st.kx_counter {
            io.log(&format!(
                "key exchange refused: counter {} not above {}",
                counter, self.st.kx_counter
            ));
            return status::COUNTER_ERROR;
        }
        let app_pub: &[u8; 32] = pt[36..68].try_into().unwrap();
        self.st.key = x25519_hchacha(&priv_key, app_pub);
        self.st.kx_counter = counter;
        self.st.read_counter = 0;
        self.st.write_counter = 0;
        self.challenge_set = false;
        self.challenge = [0; 32];
        io.log(&format!(
            "key exchange done: a new session key, valid {} days",
            ttl / 86400
        ));
        self.save(io);
        status::OK
    }

    fn command(&mut self, c: YpsoChr, p: &[u8], io: &mut dyn YpsoIo) -> u8 {
        let f = self.st.fw.info();
        if let Some((lg, 1)) = log_of(c) {
            let idx = if f.index_safevar {
                if p.len() != 8 {
                    return status::VALUE_INVALID;
                }
                match get_safevar(p) {
                    Some(v) => v,
                    None => return status::VALUE_CORRUPT,
                }
            } else {
                if p.len() != 2 {
                    return status::VALUE_INVALID;
                }
                i32::from(u16::from_le_bytes([p[0], p[1]]))
            };
            if idx < 0 || idx >= self.log_count(lg) {
                return status::ENTRY_INDEX_INVALID;
            }
            self.index[lg] = idx;
            return status::OK;
        }

        match c {
            YpsoChr::SettingId | YpsoChr::SettingIdAlt => {
                if p.len() != 8 {
                    return status::VALUE_CORRUPT;
                }
                let Some(v) = get_safevar(p) else {
                    return status::VALUE_CORRUPT;
                };
                if self.setting_get(v).is_none() {
                    return status::INVALID_ID;
                }
                self.setting_id = v;
                status::OK
            }
            YpsoChr::SettingValue | YpsoChr::SettingValueAlt => {
                if p.len() != 8 {
                    return status::VALUE_CORRUPT;
                }
                let Some(v) = get_safevar(p) else {
                    return status::VALUE_CORRUPT;
                };
                if self.setting_id < 0 {
                    return status::INVALID_ID;
                }
                self.setting_set(self.setting_id, v, io)
            }
            YpsoChr::CounterId => {
                if p.len() != 8 {
                    return status::VALUE_CORRUPT;
                }
                let Some(v) = get_safevar(p) else {
                    return status::VALUE_CORRUPT;
                };
                if !(1..=17).contains(&v) {
                    return status::INVALID_ID;
                }
                self.counter_id = v;
                status::OK
            }
            YpsoChr::SystemDate => self.set_clock(true, p, io),
            YpsoChr::SystemTime => self.set_clock(false, p, io),
            YpsoChr::StartStopBolus => {
                if f.extended {
                    if p.len() != 15 {
                        return status::VALUE_INVALID;
                    }
                    let want_crc = u16::from_le_bytes([p[13], p[14]]);
                    if ypso_crc16(&p[..13]) != want_crc {
                        return status::VALUE_CORRUPT;
                    }
                    let total = i32::from_le_bytes(p[0..4].try_into().unwrap());
                    let mins = i32::from_le_bytes(p[4..8].try_into().unwrap());
                    let now_part = i32::from_le_bytes(p[8..12].try_into().unwrap());
                    return self.start_bolus(total, mins, now_part, p[12], io);
                }
                if p.len() != 8 {
                    return status::VALUE_CORRUPT;
                }
                let Some(v) = get_safevar(p) else {
                    return status::VALUE_CORRUPT;
                };
                self.start_bolus(v, 0, 0, 0x01, io)
            }
            YpsoChr::StartStopTbr => {
                if p.len() != 16 {
                    return status::VALUE_CORRUPT;
                }
                let (Some(v), Some(w)) = (get_safevar(&p[0..8]), get_safevar(&p[8..16])) else {
                    return status::VALUE_CORRUPT;
                };
                self.set_tbr(v, w, io)
            }
            _ => status::VALUE_INVALID,
        }
    }

    fn answer(&mut self, c: YpsoChr, io: &dyn YpsoIo, out: &mut [u8]) -> Result<usize, u8> {
        if let Some((lg, kind)) = log_of(c) {
            let count = self.log_count(lg);
            if kind == 0 {
                put_safevar(out, count);
                return Ok(8);
            }
            if kind == 2 {
                let idx = self.index[lg];
                if idx < 0 || idx >= count {
                    return Err(status::ENTRY_INDEX_INVALID);
                }
                let e = if lg == 0 {
                    &self.st.events[(count - 1 - idx) as usize]
                } else {
                    &self.st.alarms[(count - 1 - idx) as usize]
                };
                entry_bytes(e, idx as u16, out);
                self.index[lg] = idx + 1;
                return Ok(19);
            }
            return Err(status::VALUE_INVALID);
        }

        match c {
            YpsoChr::SettingValue | YpsoChr::SettingValueAlt => {
                if self.setting_id < 0 {
                    return Err(status::INVALID_ID);
                }
                let Some(v) = self.setting_get(self.setting_id) else {
                    return Err(status::INVALID_ID);
                };
                put_safevar(out, v);
                Ok(8)
            }
            YpsoChr::CounterValue => {
                if self.counter_id < 0 {
                    return Err(status::INVALID_ID);
                }
                put_safevar(
                    out,
                    self.counter_id * 37 + (self.st.event_seq % 1000) as i32,
                );
                Ok(8)
            }
            YpsoChr::SystemDate => {
                let t = self.pump_now(io);
                let day = if t >= 0 {
                    t / 86400
                } else {
                    (t - 86_399) / 86400
                };
                let (yr, mo, dd) = civil_from_days(day);
                out[0..2].copy_from_slice(&(yr as u16).to_le_bytes());
                out[2] = mo as u8;
                out[3] = dd as u8;
                Ok(4)
            }
            YpsoChr::SystemTime => {
                let s = ((self.pump_now(io) % 86400) + 86400) % 86400;
                out[0] = (s / 3600) as u8;
                out[1] = (s / 60 % 60) as u8;
                out[2] = (s % 60) as u8;
                Ok(3)
            }
            YpsoChr::GetSystemStatus => Ok(self.system_status(io, out)),
            YpsoChr::GetBolusStatus => Ok(self.bolus_status(io, out)),
            _ => Err(status::VALUE_INVALID),
        }
    }

    /// Read a characteristic. Returns `Ok(bytes_written)` or `Err(att_status)`.
    pub fn on_read(
        &mut self,
        c: YpsoChr,
        io: &mut dyn YpsoIo,
        out: &mut [u8],
    ) -> Result<usize, u8> {
        let f = self.st.fw.info();
        if !ypso_has_chr(self.st.fw, c) || !ypso_chr(c).read {
            return Err(status::VALUE_INVALID);
        }
        if c == YpsoChr::ExtendedRead {
            if self.tx_off >= self.tx_len || out.len() < YPSO_PKT {
                return Err(status::VALUE_INVALID);
            }
            let k = (self.tx_len - self.tx_off).min(19);
            self.tx_frame += 1;
            out[0] = (self.tx_frame << 4) | (self.tx_frames & 0x0f);
            out[1..1 + k].copy_from_slice(&self.tx[self.tx_off..self.tx_off + k]);
            self.tx_off += k;
            return Ok(k + 1);
        }
        if c == YpsoChr::NewPublicKey {
            if !self.authorized && !self.open {
                return Err(status::INSUFFICIENT_AUTHORIZATION);
            }
            if out.len() < YPSO_PKT {
                return Err(status::VALUE_INVALID);
            }
            io.random(&mut self.challenge);
            self.challenge_set = true;
            self.tx[..32].copy_from_slice(&self.challenge);
            let pub_key = ypso_pump_public(&self.st);
            self.tx[32..64].copy_from_slice(&pub_key);
            self.tx_len = 64;
            self.tx_frames = self.tx_len.div_ceil(19) as u8;
            self.tx_frame = 1;
            out[0] = (self.tx_frame << 4) | (self.tx_frames & 0x0f);
            out[1..20].copy_from_slice(&self.tx[..19]);
            self.tx_off = 19;
            io.log("key exchange: offer read");
            return Ok(20);
        }
        if let Some(ver) = self.version_string(c) {
            let b = ver.as_bytes();
            let need = if c == YpsoChr::MasterVersion {
                b.len() + 1
            } else {
                b.len()
            };
            if need > out.len() {
                return Err(status::VALUE_INVALID);
            }
            out[..b.len()].copy_from_slice(b);
            if c == YpsoChr::MasterVersion {
                out[b.len()] = 0;
            }
            return Ok(need);
        }
        if c == YpsoChr::PairingPasskey {
            return Ok(0);
        }
        if !self.authorized && !self.open {
            return Err(status::INSUFFICIENT_AUTHORIZATION);
        }

        let mut pt = [0u8; 48];
        let n = self.answer(c, io, &mut pt)?;
        if !f.encrypted {
            if n > out.len() {
                return Err(status::VALUE_INVALID);
            }
            out[..n].copy_from_slice(&pt[..n]);
            return Ok(n);
        }

        if out.len() < YPSO_PKT {
            return Err(status::VALUE_INVALID);
        }
        let mut nonce = [0u8; 24];
        io.random(&mut nonce);
        self.st.read_counter = self.st.read_counter.wrapping_add(1);
        self.dirty = true;
        self.tx_len = ypso_seal(
            &self.st.key,
            &pt[..n],
            self.st.reboot,
            self.st.read_counter,
            &nonce,
            &mut self.tx,
        );
        self.tx_frames = self.tx_len.div_ceil(19) as u8;
        self.tx_frame = 1;
        let k = self.tx_len.min(19);
        out[0] = (self.tx_frame << 4) | (self.tx_frames & 0x0f);
        out[1..1 + k].copy_from_slice(&self.tx[..k]);
        self.tx_off = k;
        Ok(k + 1)
    }

    /// Write a characteristic. Returns ATT status code (`status::OK` on success).
    pub fn on_write(&mut self, c: YpsoChr, p: &[u8], io: &mut dyn YpsoIo) -> u8 {
        let f = self.st.fw.info();
        if !ypso_has_chr(self.st.fw, c) || !ypso_chr(c).write {
            return status::VALUE_INVALID;
        }
        if c == YpsoChr::AuthPassword {
            let right = p.len() == 16 && p == self.st.password;
            self.authorized = right || self.open;
            io.log(if right {
                "authorisation password accepted"
            } else if self.open {
                "authorisation password not this pump's, let in (open)"
            } else {
                "authorisation password wrong"
            });
            return status::OK;
        }
        if !self.authorized && !self.open {
            return status::INSUFFICIENT_AUTHORIZATION;
        }
        if !f.encrypted {
            let rc = self.command(c, p, io);
            if self.dirty {
                self.save(io);
            }
            return rc;
        }

        if p.is_empty() || p.len() > YPSO_PKT {
            return status::VALUE_INVALID;
        }
        let this_frame = p[0] >> 4;
        let frames = match p[0] & 0x0f {
            0 => 1,
            v => v,
        };
        if this_frame == 1 || c != self.rx_chr {
            self.rx_chr = c;
            self.rx_len = 0;
            self.rx_next = 1;
        }
        if this_frame != self.rx_next || self.rx_len + p.len() - 1 > self.rx.len() {
            self.rx_len = 0;
            self.rx_next = 1;
            return status::VALUE_CORRUPT;
        }
        self.rx[self.rx_len..self.rx_len + p.len() - 1].copy_from_slice(&p[1..]);
        self.rx_len += p.len() - 1;
        self.rx_next += 1;
        if this_frame < frames {
            return status::OK;
        }

        let rx_len = self.rx_len;
        let mut rx_buf = [0u8; YPSO_MSG_MAX];
        rx_buf[..rx_len].copy_from_slice(&self.rx[..rx_len]);
        self.rx_len = 0;
        self.rx_next = 1;

        if c == YpsoChr::WriteChallenge {
            return self.key_exchange(&rx_buf[..rx_len], io);
        }

        let mut pt = [0u8; YPSO_MSG_MAX];
        let Some((len, reboot, counter)) = ypso_open(&self.st.key, &rx_buf[..rx_len], &mut pt)
        else {
            io.log("a write that does not decrypt: wrong key");
            return status::ENCRYPTION_FAILED;
        };
        if reboot != self.st.reboot || counter <= self.st.write_counter {
            io.log(&format!(
                "write counter {} not ahead of {} (reboot {}/{})",
                counter, self.st.write_counter, reboot, self.st.reboot
            ));
            return status::COUNTER_ERROR;
        }
        self.st.write_counter = counter;
        self.dirty = true;
        let rc = self.command(c, &pt[..len], io);
        self.save(io);
        rc
    }

    // ---- control panel operations ----

    pub fn set_reservoir(&mut self, hundredths: i32, io: &mut dyn YpsoIo) {
        let was = self.st.reservoir;
        self.st.reservoir = hundredths.clamp(-1, 30_000);
        if self.st.reservoir < 0 && was >= 0 {
            self.log_alarm(io, alarm::NO_CARTRIDGE);
        }
        self.save(io);
    }

    fn priming_refused(&self, hundredths: i32, from_reservoir: bool) -> Option<&'static str> {
        if !self.st.suspended {
            return Some("stop (suspend) the pump first, as on the pump itself");
        }
        if hundredths <= 0 {
            return Some("the amount must be more than 0");
        }
        if from_reservoir && self.st.reservoir < 0 {
            return Some("there is no cartridge: change the cartridge first");
        }
        if from_reservoir && hundredths > self.st.reservoir {
            return Some("there is not that much insulin in the cartridge");
        }
        None
    }

    pub fn change_cartridge(
        &mut self,
        hundredths: i32,
        io: &mut dyn YpsoIo,
    ) -> Option<&'static str> {
        if let Some(no) = self.priming_refused(hundredths, false) {
            return Some(no);
        }
        if hundredths > 30_000 {
            return Some("a cartridge holds at most 300 U here");
        }
        self.st.reservoir = hundredths;
        self.record_event(io, ev::REWIND_FINISHED, 0, 0, 0);
        io.log(&format!(
            "new cartridge (rewind): {}.{:02} U",
            hundredths / 100,
            hundredths % 100
        ));
        self.save(io);
        None
    }

    fn prime(
        &mut self,
        ev_type: u8,
        hundredths: i32,
        what: &str,
        io: &mut dyn YpsoIo,
    ) -> Option<&'static str> {
        if let Some(no) = self.priming_refused(hundredths, true) {
            return Some(no);
        }
        if hundredths > 0xffff {
            return Some("too much for one prime");
        }
        self.st.reservoir -= hundredths;
        self.record_event(io, ev_type, hundredths as u16, 0, 0);
        io.log(&format!(
            "{}: {}.{:02} U",
            what,
            hundredths / 100,
            hundredths % 100
        ));
        self.save(io);
        None
    }

    pub fn prime_line(&mut self, hundredths: i32, io: &mut dyn YpsoIo) -> Option<&'static str> {
        self.prime(ev::PRIMING_FINISHED, hundredths, "tubing primed", io)
    }

    pub fn fill_cannula(&mut self, hundredths: i32, io: &mut dyn YpsoIo) -> Option<&'static str> {
        self.prime(
            ev::CANNULA_PRIMING_FINISHED,
            hundredths,
            "cannula filled",
            io,
        )
    }

    pub fn set_battery(&mut self, level: u8, io: &mut dyn YpsoIo) {
        self.st.battery = level.min(6);
        self.save(io);
    }

    pub fn set_open(&mut self, open: bool) {
        self.open = open;
    }

    pub fn set_suspended(&mut self, on: bool, io: &mut dyn YpsoIo) {
        if self.st.suspended == on {
            return;
        }
        self.st.suspended = on;
        if on {
            if self.st.imm.status == 1 {
                self.end_immediate(io, true);
            }
            if self.st.slow.seq != 0 {
                self.end_slow(io, true);
            }
            if self.st.tbr_percent != 100 {
                self.end_tbr(io, true);
            }
        }
        self.record_event(io, ev::PUMP_MODE_CHANGED, if on { 3 } else { 10 }, 0, 0);
        self.save(io);
    }

    pub fn reboot(&mut self, io: &mut dyn YpsoIo) {
        self.st.reboot = self.st.reboot.wrapping_add(1);
        self.authorized = false;
        self.save(io);
        io.log(&format!(
            "pump restarted: reboot counter {}",
            self.st.reboot
        ));
    }

    pub fn status_json(&self, io: &dyn YpsoIo) -> String {
        let st = &self.st;
        let name = ypso_name(st);
        let now = io.now();
        let tbr_left = if st.tbr_percent != 100 {
            (st.tbr_minutes - ((now - st.tbr_start) / 60) as i32).max(0)
        } else {
            0
        };
        let last_alarm = if st.n_alarms > 0 {
            st.alarms[usize::from(st.n_alarms) - 1].ev_type
        } else {
            0
        };
        let mut s = String::new();
        let _ = write!(
            s,
            "{{\"fw\":{},\"firmware\":\"{}\",\"name\":\"{}\",\"serial\":{},\"connected\":{},\"authorized\":{},\"open\":{},\
             \"reservoir\":{},\"battery\":{},\"suspended\":{},\"basalNow\":{},\"tbrPercent\":{},\
             \"tbrLeft\":{},\"bolusActive\":{},\"bolusDelivered\":{},\"bolusTotal\":{},\
             \"extendedActive\":{},\"extendedDelivered\":{},\"extendedTotal\":{},\"reboot\":{},\
             \"readCounter\":{},\"writeCounter\":{},\"events\":{},\"alarms\":{},\"lastAlarm\":{},\"pumpTime\":{}}}",
            st.fw as u8,
            st.fw.info().master,
            name,
            st.serial,
            self.connected,
            self.authorized,
            self.open,
            st.reservoir,
            st.battery,
            st.suspended,
            self.basal_now(io),
            st.tbr_percent,
            tbr_left,
            st.imm.status == 1,
            st.imm.delivered,
            st.imm.total,
            st.slow.seq != 0,
            st.slow.delivered + st.slow.now_delivered,
            st.slow.total + st.slow.now_total,
            st.reboot,
            st.read_counter,
            st.write_counter,
            st.n_events,
            st.n_alarms,
            last_alarm,
            self.pump_now(io),
        );
        s
    }
}
