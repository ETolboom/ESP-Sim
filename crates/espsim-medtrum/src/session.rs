//! The connect session (`AUTH_REQ`, `SYNCHRONIZE`, `SUBSCRIBE`) and command
//! opcodes for the Medtrum patch.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::crypto::gen_key;
use crate::delivery::Delivery;
use crate::frame::{encode_response, Frag};
use crate::log::{MedtrumLog, MedtrumReads};
use crate::status::{PatchState, Status, STATUS_MAX};

/// Platform randomness provider for session tokens.
pub trait RandomSource {
    fn fill_bytes(&mut self, out: &mut [u8]);
}

pub mod cmd {
    pub const SYNCHRONIZE: u8 = 3;
    pub const SUBSCRIBE: u8 = 4;
    pub const AUTH_REQ: u8 = 5;
    pub const GET_DEVICE_TYPE: u8 = 6;
    pub const SET_TIME: u8 = 10;
    pub const GET_TIME: u8 = 11;
    pub const SET_TIME_ZONE: u8 = 12;
    pub const PRIME: u8 = 16;
    pub const ACTIVATE: u8 = 18;
    pub const SET_BOLUS: u8 = 19;
    pub const CANCEL_BOLUS: u8 = 20;
    pub const SET_BASAL_PROFILE: u8 = 21;
    pub const SET_TEMP_BASAL: u8 = 24;
    pub const CANCEL_TEMP_BASAL: u8 = 25;
    pub const SUSPEND_PUMP: u8 = 28;
    pub const RESUME_PUMP: u8 = 29;
    pub const POLL_PATCH: u8 = 30;
    pub const STOP_PATCH: u8 = 31;
    pub const READ_BOLUS_STATE: u8 = 34;
    pub const SET_PATCH: u8 = 35;
    pub const SET_BOLUS_MOTOR: u8 = 36;
    pub const GET_RECORD: u8 = 99;
    pub const CLEAR_ALARM: u8 = 115;
}

pub mod response {
    pub const OK: u16 = 0x0000;
    pub const SKIP: u16 = 0x4000;
    pub const BAD_TOKEN: u16 = 7;
    pub const BAD_STATE: u16 = 8;
    pub const NO_RECORD: u16 = 0x00FE;
}

#[derive(Debug, Clone)]
pub struct MedtrumPatch {
    pub sn: [u8; 4],
    pub device_type: u8,
    pub sw_version: [u8; 3],
    pub session_token: [u8; 4],
    pub authenticated: bool,
    pub subscribed: bool,
    pub subscribe_mask: u16,
    pub sync_tail: u8,
    pub status: Status,
    pub delivery: Delivery,
    pub log: MedtrumLog,
    pub reads: MedtrumReads,
}

impl MedtrumPatch {
    pub fn new(sn: [u8; 4]) -> Self {
        let status = Status {
            state: PatchState::NONE,
            ..Status::default()
        };
        Self {
            sn,
            device_type: 0,
            sw_version: [0; 3],
            session_token: [0; 4],
            authenticated: false,
            subscribed: false,
            subscribe_mask: 0,
            sync_tail: 0,
            status,
            delivery: Delivery::default(),
            log: MedtrumLog::new(),
            reads: MedtrumReads::new(),
        }
    }

    pub fn set_state(&mut self, state: u8) {
        self.seg_halt(state);
        self.status.state = state;
        self.seg_resume(self.delivery.patch_time);
    }

    pub fn notification(&self, out: &mut [u8]) -> usize {
        self.status.encode_payload(out)
    }

    fn key_matches(&self, key: &[u8]) -> bool {
        let reversed = [self.sn[3], self.sn[2], self.sn[1], self.sn[0]];
        gen_key(reversed) == key
    }

    /// Handle one decoded request frame. Returns `Some(frag_count)` for the
    /// response, or `None` if the command is unsupported or malformed.
    pub fn handle(
        &mut self,
        command: u8,
        sequence: u8,
        content: &[u8],
        frags: &mut [Frag],
    ) -> Option<usize> {
        match command {
            cmd::AUTH_REQ => {
                if content.len() < 9 {
                    return None;
                }
                let token = &content[1..5];
                let key = &content[5..9];
                if !self.key_matches(key) {
                    self.authenticated = false;
                    return encode_response(command, sequence, response::BAD_TOKEN, &[], frags);
                }
                self.session_token.copy_from_slice(token);
                self.authenticated = true;
                let payload = [
                    self.status.state,
                    self.device_type,
                    self.sw_version[0],
                    self.sw_version[1],
                    self.sw_version[2],
                ];
                encode_response(command, sequence, response::OK, &payload, frags)
            }
            cmd::SYNCHRONIZE => {
                if !self.authenticated {
                    return encode_response(command, sequence, response::BAD_TOKEN, &[], frags);
                }
                let mut payload = [0u8; STATUS_MAX + 1];
                let n = self.status.encode_payload(&mut payload[..STATUS_MAX]);
                if n == 0 {
                    return None;
                }
                payload[n] = self.sync_tail;
                encode_response(command, sequence, response::OK, &payload[..n + 1], frags)
            }
            cmd::SUBSCRIBE => {
                if !self.authenticated {
                    return encode_response(command, sequence, response::BAD_TOKEN, &[], frags);
                }
                if content.len() >= 2 {
                    self.subscribe_mask = u16::from_le_bytes([content[0], content[1]]);
                }
                self.subscribed = true;
                let payload = [self.status.state];
                encode_response(command, sequence, response::OK, &payload, frags)
            }
            _ => self.command(command, sequence, content, frags),
        }
    }
}
