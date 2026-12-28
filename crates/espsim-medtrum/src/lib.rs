//! ESP-Sim Medtrum patch: the wire framing, crypto, delivery model, record log,
//! and serial validation of MedtrumKit.
//!
//! TEST EQUIPMENT ONLY. Delivers nothing; never use for therapy.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod crc8;
pub mod crypto;
pub mod delivery;
pub mod frame;
pub mod log;
pub mod request;
pub mod serial;
pub mod session;
pub mod status;

pub use crc8::{crc8, CRC8_TABLE};
pub use crypto::{gen_key, gen_session_token, random_gen, simple_crypt, simple_decrypt, INV_SBOX, SBOX};
pub use delivery::Delivery;
pub use frame::{
    encode_request, encode_response, Frag, PacketDecoder, CONTENT_MAX, FRAGS_MAX, FRAG_MAX,
    FRAME_MAX,
};
pub use log::{
    EndReason, MedtrumLog, MedtrumRead, MedtrumReads, MedtrumRec, RecType,
    ALARM_CODE_SUSPENDED, AUTO3_CODE_RESUMED, BOLUS_CAUSE_DONE, BOLUS_CAUSE_STOPPED, LOG_CAP,
    LOG_SMALL, READS_CAP, RECORD_MAX, TIME_SANE_FLOOR,
};
pub use request::RequestAssembler;
pub use serial::{
    serial_advert_bytes, serial_generate, serial_model, serial_parse, serial_valid,
};
pub use session::{cmd, response, MedtrumPatch, RandomSource};
pub use status::{
    mask, PatchState, Status, ALARM_EXPIRES_SOON, ALARM_LOW_BATTERY, ALARM_LOW_RESERVOIR,
    ALERT_DAILY, ALERT_HOURLY, BASAL_ABSOLUTE_TEMP, BASAL_PROFILE_MAX, BASAL_STANDARD,
    PRIME_FULL, STATUS_MAX,
};
