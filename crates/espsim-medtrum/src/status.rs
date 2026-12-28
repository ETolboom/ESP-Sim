//! Patch states, field masks, and status notification payload encoding.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

pub const PRIME_FULL: u8 = 240;
pub const STATUS_MAX: usize = 64;
pub const BASAL_PROFILE_MAX: usize = 150;

pub const ALARM_LOW_BATTERY: u16 = 0x0001;
pub const ALARM_LOW_RESERVOIR: u16 = 0x0002;
pub const ALARM_EXPIRES_SOON: u16 = 0x0004;

pub const ALERT_HOURLY: u16 = 4;
pub const ALERT_DAILY: u16 = 5;

pub const BASAL_STANDARD: u8 = 1;
pub const BASAL_ABSOLUTE_TEMP: u8 = 6;

pub mod mask {
    pub const SUSPEND: u16 = 0x0001;
    pub const NORMAL_BOLUS: u16 = 0x0002;
    pub const EXTENDED_BOLUS: u16 = 0x0004;
    pub const BASAL: u16 = 0x0008;
    pub const SETUP: u16 = 0x0010;
    pub const RESERVOIR: u16 = 0x0020;
    pub const START_TIME: u16 = 0x0040;
    pub const BATTERY: u16 = 0x0080;
    pub const STORAGE: u16 = 0x0100;
    pub const ALARM: u16 = 0x0200;
    pub const AGE: u16 = 0x0400;
    pub const MAGNETO_PLACE: u16 = 0x0800;
    pub const UNUSED_CGM: u16 = 0x1000;
    pub const UNUSED_COMMAND_CONFIRM: u16 = 0x2000;
    pub const UNUSED_AUTO_STATUS: u16 = 0x4000;
    pub const UNUSED_LEGACY: u16 = 0x8000;
}

/// Patch state constants matching MedtrumKit's `PatchState`.
#[allow(non_snake_case)]
pub mod PatchState {
    pub const NONE: u8 = 0;
    pub const IDLE: u8 = 1;
    pub const FILLED: u8 = 2;
    pub const PRIMING: u8 = 3;
    pub const PRIMED: u8 = 4;
    pub const EJECTING: u8 = 5;
    pub const EJECTED: u8 = 6;
    pub const ACTIVE: u8 = 32;
    pub const ACTIVE_ALT: u8 = 33;
    pub const LOW_BG_SUSPENDED: u8 = 64;
    pub const LOW_BG_SUSPENDED2: u8 = 65;
    pub const AUTO_SUSPENDED: u8 = 66;
    pub const HOURLY_MAX_SUSPENDED: u8 = 67;
    pub const DAILY_MAX_SUSPENDED: u8 = 68;
    pub const SUSPENDED: u8 = 69;
    pub const PAUSED: u8 = 70;
    pub const OCCLUSION: u8 = 96;
    pub const EXPIRED: u8 = 97;
    pub const RESERVOIR_EMPTY: u8 = 98;
    pub const PATCH_FAULT: u8 = 99;
    pub const PATCH_FAULT2: u8 = 100;
    pub const BASE_FAULT: u8 = 101;
    pub const BATTERY_OUT: u8 = 102;
    pub const NO_CALIBRATION: u8 = 103;
    pub const STOPPED: u8 = 128;

    pub const fn is_setup(state: u8) -> bool {
        matches!(
            state,
            NONE | IDLE | FILLED | PRIMING | PRIMED | EJECTING | EJECTED
        )
    }

    pub const fn is_running(state: u8) -> bool {
        matches!(
            state,
            ACTIVE
                | ACTIVE_ALT
                | LOW_BG_SUSPENDED
                | LOW_BG_SUSPENDED2
                | AUTO_SUSPENDED
                | HOURLY_MAX_SUSPENDED
                | DAILY_MAX_SUSPENDED
                | PAUSED
                | SUSPENDED
        )
    }

    pub const fn is_terminated(state: u8) -> bool {
        matches!(
            state,
            OCCLUSION
                | EXPIRED
                | RESERVOIR_EMPTY
                | PATCH_FAULT
                | PATCH_FAULT2
                | BASE_FAULT
                | BATTERY_OUT
                | NO_CALIBRATION
                | STOPPED
        )
    }

    pub const fn is_suspended(state: u8) -> bool {
        matches!(
            state,
            LOW_BG_SUSPENDED
                | LOW_BG_SUSPENDED2
                | AUTO_SUSPENDED
                | HOURLY_MAX_SUSPENDED
                | DAILY_MAX_SUSPENDED
                | PAUSED
                | SUSPENDED
        )
    }

    pub const fn is_fault(state: u8) -> bool {
        matches!(
            state,
            OCCLUSION | RESERVOIR_EMPTY | PATCH_FAULT | PATCH_FAULT2 | BATTERY_OUT
        )
    }

    pub const fn is_delivery_halted(state: u8) -> bool {
        is_suspended(state) || is_terminated(state)
    }

    pub const fn before_priming(state: u8) -> bool {
        matches!(state, NONE | IDLE | FILLED)
    }

    pub const fn completed_priming(state: u8) -> bool {
        matches!(state, EJECTED | EJECTING | PRIMED)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Status {
    pub state: u8,
    pub mask: u16,

    pub suspend_time: u32,
    pub bolus_type: u8,
    pub bolus_completed: bool,
    pub bolus_delivered: u16,
    pub extended_bolus: [u8; 3],
    pub basal_type: u8,
    pub basal_sequence: u16,
    pub basal_patch_id: u16,
    pub basal_start_time: u32,
    pub basal_rate: u16,
    pub basal_delivery: u16,
    pub prime_progress: u8,
    pub reservoir: u16,
    pub start_time: u32,
    pub battery: u32,
    pub storage_sequence: u16,
    pub storage_patch_id: u16,
    pub alarm_flags: u16,
    pub alarm_unused: [u8; 2],
    pub patch_age: u32,
    pub magneto_placement: u16,
    pub unused_cgm: [u8; 5],
    pub unused_command_confirm: [u8; 2],
    pub unused_auto_status: [u8; 2],
    pub unused_legacy: [u8; 2],
}

impl Status {
    /// Build the notification payload: state, mask (LE), then each masked
    /// field in MedtrumKit's fixed order. Returns `0` if `out` is too small.
    pub fn encode_payload(&self, out: &mut [u8]) -> usize {
        let mut b = [0u8; STATUS_MAX];
        let mut n = 0usize;
        let m = self.mask;

        b[n] = self.state;
        n += 1;
        b[n..n + 2].copy_from_slice(&m.to_le_bytes());
        n += 2;

        if (m & mask::SUSPEND) != 0 {
            b[n..n + 4].copy_from_slice(&self.suspend_time.to_le_bytes());
            n += 4;
        }
        if (m & mask::NORMAL_BOLUS) != 0 {
            b[n] = self.bolus_type | if self.bolus_completed { 0x80 } else { 0x00 };
            n += 1;
            b[n..n + 2].copy_from_slice(&self.bolus_delivered.to_le_bytes());
            n += 2;
        }
        if (m & mask::EXTENDED_BOLUS) != 0 {
            b[n..n + 3].copy_from_slice(&self.extended_bolus);
            n += 3;
        }
        if (m & mask::BASAL) != 0 {
            let rate_delivery =
                (u32::from(self.basal_delivery) << 12) | u32::from(self.basal_rate & 0x0fff);
            b[n] = self.basal_type;
            n += 1;
            b[n..n + 2].copy_from_slice(&self.basal_sequence.to_le_bytes());
            n += 2;
            b[n..n + 2].copy_from_slice(&self.basal_patch_id.to_le_bytes());
            n += 2;
            b[n..n + 4].copy_from_slice(&self.basal_start_time.to_le_bytes());
            n += 4;
            let rd = rate_delivery.to_le_bytes();
            b[n..n + 3].copy_from_slice(&rd[..3]);
            n += 3;
        }
        if (m & mask::SETUP) != 0 {
            b[n] = self.prime_progress;
            n += 1;
        }
        if (m & mask::RESERVOIR) != 0 {
            b[n..n + 2].copy_from_slice(&self.reservoir.to_le_bytes());
            n += 2;
        }
        if (m & mask::START_TIME) != 0 {
            b[n..n + 4].copy_from_slice(&self.start_time.to_le_bytes());
            n += 4;
        }
        if (m & mask::BATTERY) != 0 {
            let bat = self.battery.to_le_bytes();
            b[n..n + 3].copy_from_slice(&bat[..3]);
            n += 3;
        }
        if (m & mask::STORAGE) != 0 {
            b[n..n + 2].copy_from_slice(&self.storage_sequence.to_le_bytes());
            n += 2;
            b[n..n + 2].copy_from_slice(&self.storage_patch_id.to_le_bytes());
            n += 2;
        }
        if (m & mask::ALARM) != 0 {
            b[n..n + 2].copy_from_slice(&self.alarm_flags.to_le_bytes());
            n += 2;
            b[n..n + 2].copy_from_slice(&self.alarm_unused);
            n += 2;
        }
        if (m & mask::AGE) != 0 {
            b[n..n + 4].copy_from_slice(&self.patch_age.to_le_bytes());
            n += 4;
        }
        if (m & mask::MAGNETO_PLACE) != 0 {
            b[n..n + 2].copy_from_slice(&self.magneto_placement.to_le_bytes());
            n += 2;
        }
        if (m & mask::UNUSED_CGM) != 0 {
            b[n..n + 5].copy_from_slice(&self.unused_cgm);
            n += 5;
        }
        if (m & mask::UNUSED_COMMAND_CONFIRM) != 0 {
            b[n..n + 2].copy_from_slice(&self.unused_command_confirm);
            n += 2;
        }
        if (m & mask::UNUSED_AUTO_STATUS) != 0 {
            b[n..n + 2].copy_from_slice(&self.unused_auto_status);
            n += 2;
        }
        if (m & mask::UNUSED_LEGACY) != 0 {
            b[n..n + 2].copy_from_slice(&self.unused_legacy);
            n += 2;
        }

        if n > out.len() {
            return 0;
        }
        out[..n].copy_from_slice(&b[..n]);
        n
    }
}
