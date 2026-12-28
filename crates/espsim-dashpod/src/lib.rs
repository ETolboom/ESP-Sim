//! Portable `#![no_std]` Omnipod DASH and Omnipod 5 pod simulator core.
//!
//! TEST EQUIPMENT ONLY. This pretends to be an insulin pod so that controller
//! apps can be developed and tested without a real one. It delivers nothing,
//! and nothing it reports reflects a real pod. Never use it for therapy.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::cell::RefCell;

use espsim_crypto::p256_keygen;

pub mod command;
pub mod eap;
pub mod link;
pub mod message;
#[cfg(feature = "o5")]
pub mod o5;
pub mod pair;
pub mod pod;
pub mod response;

pub use command::*;
pub use eap::*;
pub use link::*;
pub use message::*;
#[cfg(feature = "o5")]
pub use o5::*;
pub use pair::*;
pub use pod::*;
pub use response::*;

/// Largest link-layer packet: DASH packets are up to 21 bytes, Omnipod 5 packets 244.
pub const DASH_PKT_MAX: usize = 248;
/// Largest message payload: Omnipod 5 pairing sends certificates of ~1.1 KB.
pub const DASH_MSG_MAX: usize = 2048;
pub const DASH_WAIT_FOREVER: u32 = u32::MAX;
pub const DASH_O5_PACKET: usize = 244;
pub const DASH_ADVERTISED_NAME: &str = " :: Fake POD ::";

pub const DASH_MSG_CLEAR: u8 = 0;
pub const DASH_MSG_ENCRYPTED: u8 = 1;
pub const DASH_MSG_SESSION: u8 = 2;
pub const DASH_MSG_PAIRING: u8 = 3;
pub const DASH_MSG_ENCRYPTED_SIGNED: u8 = 4;

pub const DASH_STATE_MAGIC: u32 = 0x4441_5348; // "DASH"
pub const DASH_STATE_VERSION: u32 = 2;

pub const DASH_PROGRESS_INITIAL: i8 = 0;
pub const DASH_PROGRESS_MEMORY_INITIALIZED: i8 = 1;
pub const DASH_PROGRESS_REMINDER_INITIALIZED: i8 = 2;
pub const DASH_PROGRESS_PAIRING_COMPLETED: i8 = 3;
pub const DASH_PROGRESS_PRIMING: i8 = 4;
pub const DASH_PROGRESS_PRIMING_COMPLETED: i8 = 5;
pub const DASH_PROGRESS_BASAL_INITIALIZED: i8 = 6;
pub const DASH_PROGRESS_INSERTING_CANNULA: i8 = 7;
pub const DASH_PROGRESS_RUNNING_ABOVE_50U: i8 = 8;
pub const DASH_PROGRESS_RUNNING_BELOW_50U: i8 = 9;
pub const DASH_PROGRESS_FAULT: i8 = 13;
pub const DASH_PROGRESS_ACTIVATION_TIME_EXCEEDED: i8 = 14;
pub const DASH_PROGRESS_INACTIVE: i8 = 15;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DashPodType {
    #[default]
    Dash = 0,
    O5 = 1,
}

impl DashPodType {
    pub fn from_u8(v: u8) -> Self {
        if v == Self::O5 as u8 {
            Self::O5
        } else {
            Self::Dash
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DashCrash {
    #[default]
    None = 0,
    Before = 1,
    After = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DashMsg {
    pub version: u8,
    pub eqos: u8,
    pub sas: bool,
    pub tfs: bool,
    pub ack: bool,
    pub priority: bool,
    pub last_message: bool,
    pub gateway: bool,
    pub msg_type: u8,
    pub seq: u8,
    pub ack_num: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub header: [u8; 16],
    pub encrypted: bool,
    pub signed: bool,
    pub payload: Vec<u8>,
}

impl Default for DashMsg {
    fn default() -> Self {
        Self {
            version: 0,
            eqos: 0,
            sas: false,
            tfs: false,
            ack: false,
            priority: false,
            last_message: false,
            gateway: false,
            msg_type: DASH_MSG_CLEAR,
            seq: 0,
            ack_num: 0,
            src: [0; 4],
            dst: [0; 4],
            header: [0; 16],
            encrypted: false,
            signed: false,
            payload: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DashState {
    pub magic: u32,
    pub version: u32,
    pub pod_type: u8,

    pub o5_has_pdm_id: bool,
    pub o5_pdm_id: [u8; 4],
    pub o5_key: [u8; 32],

    pub paired: bool,
    pub ltk: [u8; 16],
    pub eap_aka_seq: u64,

    pub has_id: bool,
    pub id: [u8; 4],

    pub msg_seq: u8,
    pub cmd_seq: u8,
    pub nonce_seq: u64,
    pub last_prog_seq: u8,

    pub has_session: bool,
    pub nonce_prefix: [u8; 8],
    pub ck: [u8; 16],

    pub progress: i8,
    pub activation_ms: i64,

    pub reservoir: u16,
    pub alerts: u8,
    pub fault: u8,
    pub fault_time: u16,
    pub delivered: u16,
    pub trigger_times: [u16; 8],

    pub bolus_end_ms: i64,
    pub temp_basal_end_ms: i64,
    pub extended_bolus_active: bool,
    pub basal_active: bool,

    pub saved_ms: i64,
}

impl Default for DashState {
    fn default() -> Self {
        Self {
            magic: DASH_STATE_MAGIC,
            version: DASH_STATE_VERSION,
            pod_type: DashPodType::Dash as u8,
            o5_has_pdm_id: false,
            o5_pdm_id: [0; 4],
            o5_key: [0; 32],
            paired: false,
            ltk: [0; 16],
            eap_aka_seq: 0,
            has_id: false,
            id: [0; 4],
            msg_seq: 0,
            cmd_seq: 0,
            nonce_seq: 0,
            last_prog_seq: 0,
            has_session: false,
            nonce_prefix: [0; 8],
            ck: [0; 16],
            progress: DASH_PROGRESS_INITIAL,
            activation_ms: 0,
            reservoir: 3000,
            alerts: 0,
            fault: 0,
            fault_time: 0,
            delivered: 0,
            trigger_times: [0; 8],
            bolus_end_ms: 0,
            temp_basal_end_ms: 0,
            extended_bolus_active: false,
            basal_active: false,
            saved_ms: 0,
        }
    }
}

/// Create a fresh, unpaired pod state with a full 150 U reservoir (3000 pulses).
pub fn dash_state_fresh(
    now_ms: i64,
    pod_type: DashPodType,
    rng: &mut dyn FnMut(&mut [u8]),
) -> DashState {
    let mut st = DashState {
        magic: DASH_STATE_MAGIC,
        version: DASH_STATE_VERSION,
        pod_type: pod_type as u8,
        reservoir: 3000,
        activation_ms: now_ms,
        ..DashState::default()
    };
    if pod_type == DashPodType::O5 {
        if let Some(k) = p256_keygen(rng) {
            st.o5_key = k;
        }
    }
    st
}

pub fn dash_state_valid(st: &DashState) -> bool {
    st.magic == DASH_STATE_MAGIC && st.version == DASH_STATE_VERSION
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DashEvType {
    Cmd = 0,
    Data = 1,
    Connected = 2,
    Disconnected = 3,
    Stop = 4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DashEv {
    pub kind: DashEvType,
    pub data: Vec<u8>,
}

impl DashEv {
    pub fn empty(kind: DashEvType) -> Self {
        Self {
            kind,
            data: Vec::new(),
        }
    }

    pub fn packet(kind: DashEvType, data: &[u8]) -> Self {
        Self {
            kind,
            data: data.to_vec(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DashAdv {
    pub pod_type: u8,
    pub id: Option<[u8; 4]>,
    pub pdm_id: Option<[u8; 4]>,
    pub fault: u8,
    pub alerts: u8,
}

/// Shared pod state guarded between the BLE pod loop and the control panel.
#[derive(Clone, Debug)]
pub struct DashShared {
    pub st: DashState,
    pub connected: bool,
    pub crash_next: DashCrash,
    pub adv_fault: u8,
    pub adv_alerts: u8,
    pub adv_valid: bool,
}

impl DashShared {
    pub fn new(restored: Option<&DashState>, now_ms: i64, rng: &mut dyn FnMut(&mut [u8])) -> Self {
        let st = match restored {
            Some(s) if dash_state_valid(s) => s.clone(),
            _ => dash_state_fresh(now_ms, DashPodType::Dash, rng),
        };
        Self {
            st,
            connected: false,
            crash_next: DashCrash::None,
            adv_fault: 0,
            adv_alerts: 0,
            adv_valid: false,
        }
    }
}

/// Lock abstraction allowing `#![no_std]` single-threaded use or `std::sync::Mutex`.
pub trait DashStateLock {
    fn with_state<R>(&self, f: impl FnOnce(&mut DashShared) -> R) -> R;
}

/// Built-in single-threaded lock for `#![no_std]` callers and unit tests.
pub struct SingleThreadedLock(RefCell<DashShared>);

impl SingleThreadedLock {
    pub fn new(shared: DashShared) -> Self {
        Self(RefCell::new(shared))
    }
}

impl DashStateLock for SingleThreadedLock {
    fn with_state<R>(&self, f: impl FnOnce(&mut DashShared) -> R) -> R {
        f(&mut self.0.borrow_mut())
    }
}

/// Minimal platform I/O subset required by control panel commands.
pub trait DashPanelIo {
    fn now_ms(&self) -> i64;
    fn save(&mut self, st: &DashState);
    fn advertise(&mut self, adv: &DashAdv);
    fn disconnect(&mut self);
    fn random(&mut self, out: &mut [u8]);
    fn log(&mut self, _level: char, _msg: &str) {}
    fn utc_offset_secs(&self) -> i32 {
        0
    }
}

/// Full platform I/O required by the pod loop (`dash_pod_run`) and link layer.
pub trait DashIo: DashPanelIo {
    fn next_event(&mut self, timeout_ms: u32) -> Option<DashEv>;
    fn notify_cmd(&mut self, data: &[u8]);
    fn notify_data(&mut self, data: &[u8]);
    fn crash(&mut self);
}
