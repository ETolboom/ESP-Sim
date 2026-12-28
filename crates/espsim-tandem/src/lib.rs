//! Pure `#![no_std]` Tandem insulin pump (t:slim X2 / Mobi) simulator,
//! following `faketandem` (`github.com/jwoglom/faketandem`).
//!
//! TEST EQUIPMENT ONLY: delivers nothing; reservoir, history, and readings are
//! synthetic.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

#![no_std]

extern crate alloc;

pub mod cartridge;
pub mod delivery;
pub mod frame;
pub mod handlers_control;
pub mod handlers_settings;
pub mod handlers_status;
pub mod history;
// Generated: tools/tandemgen writes it, and CI compares it byte for byte.
#[rustfmt::skip]
pub mod msgs;
pub mod pairing;
pub mod panel;
pub mod pump;
pub mod state;

pub use frame::{
    td_body_build, td_chunk_for_mtu, td_crc16, td_fragment, td_fragment_count, td_signature_ok,
    Reassembly, TdMessage, TdReassembly, TD_BODY_MAX, TD_CHUNK_DEFAULT, TD_FRAGMENTS_MAX,
    TD_FRAGMENT_MAX, TD_PAYLOAD_MAX, TD_TRAILER,
};
pub use msgs::{
    td_cstr, td_msg_find, td_set_str, TdChr, TdMsg, TdMsgInfo, TD_MSG_CODEC,
    TD_MSG_MODIFIES_INSULIN, TD_MSG_REQUEST, TD_MSG_SIGNED, TD_MSG_STREAM, TD_MSG_TABLE,
    TD_MSG_VARIABLE,
};
pub use state::{
    td_chr_uuid, td_chr_writable, td_manufacturer_data, td_seconds, td_session_key, TandemIo,
    TandemPump, TandemState, TdAlert, TdBasalCycle, TdCartridge, TdCycleEvent, TdIdpProfile,
    TdIdpSegment, TdIob, TdIobDose, TdJpakeStep, TdNote, TdPairingState, TdRequest, TdWorkflow,
    TD_ALARM_OCCLUSION, TD_ALARM_RESUME_PUMP, TD_ALARM_RESUME_PUMP2, TD_ALERTS_MAX,
    TD_ALERT_LOW_INSULIN, TD_ALERT_LOW_POWER, TD_BASAL_CYCLE_MS, TD_CYCLE_EVENTS_MAX,
    TD_HISTORY_RECORD, TD_HISTORY_SAVED, TD_HISTORY_STORED, TD_IDP_NAME, TD_IDP_PROFILES_MAX,
    TD_IDP_SEGMENTS_MAX, TD_IOB_BOLUSES_MAX, TD_IOB_DEVIATIONS_MAX, TD_KEY_MAX, TD_SERIAL_MAX,
    TD_SERVICE_UUID16, TD_STATE_MAGIC, TD_STATE_VERSION,
};
