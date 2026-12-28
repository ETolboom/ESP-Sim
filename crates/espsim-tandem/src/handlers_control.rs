//! Tandem pump control request handlers.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::msgs::*;
use crate::state::{
    TandemIo, TandemPump, TdNote, TdRequest, TD_ALARM_RESUME_PUMP, TD_ALARM_RESUME_PUMP2,
    TD_QE_BOLUS_CHANGE,
};

const NACK_INVALID_PUMPING_STATE: i8 = 1;
const TEMP_RATE_PERCENT_MAX: u16 = 250;
const TEMP_RATE_MINUTES_MIN: i32 = 15;
const TEMP_RATE_MINUTES_MAX: i32 = 72 * 60;
const TEMP_RATE_MINIMUM: f64 = 100.0;

struct AckEntry {
    request: TdMsg,
    response: TdMsg,
    len: u8,
    cargo: [u8; 5],
}

const ACKNOWLEDGED: &[AckEntry] = &[
    AckEntry {
        request: TdMsg::RemoteBgEntryRequest,
        response: TdMsg::RemoteBgEntryResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::RemoteCarbEntryRequest,
        response: TdMsg::RemoteCarbEntryResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::BolusPermissionReleaseRequest,
        response: TdMsg::BolusPermissionReleaseResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::PlaySoundRequest,
        response: TdMsg::PlaySoundResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::DisconnectPumpRequest,
        response: TdMsg::DisconnectPumpResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::UserInteractionRequest,
        response: TdMsg::UserInteractionResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::StreamDataPreflightRequest,
        response: TdMsg::StreamDataPreflightResponse,
        len: 3,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::PrimeTubingSuspendRequest,
        response: TdMsg::PrimeTubingSuspendResponse,
        len: 3,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::AdditionalBolusRequest,
        response: TdMsg::AdditionalBolusResponse,
        len: 5,
        cargo: [0, 1, 0, 0, 0],
    },
    AckEntry {
        request: TdMsg::ActivateShelfModeRequest,
        response: TdMsg::ActivateShelfModeResponse,
        len: 0,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::FactoryResetRequest,
        response: TdMsg::FactoryResetResponse,
        len: 0,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::FactoryResetBRequest,
        response: TdMsg::FactoryResetBResponse,
        len: 0,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::SetPumpAlertSnoozeRequest,
        response: TdMsg::SetPumpAlertSnoozeResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::SetAutoOffAlertRequest,
        response: TdMsg::SetAutoOffAlertResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::SetBgReminderRequest,
        response: TdMsg::SetBgReminderResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::SetSiteChangeReminderRequest,
        response: TdMsg::SetSiteChangeReminderResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::SetMissedMealBolusReminderRequest,
        response: TdMsg::SetMissedMealBolusReminderResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::SetLowInsulinAlertRequest,
        response: TdMsg::SetLowInsulinAlertResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::SetIDPSettingsRequest,
        response: TdMsg::SetIDPSettingsResponse,
        len: 2,
        cargo: [0, 2, 0, 0, 0],
    },
    AckEntry {
        request: TdMsg::SetActiveIDPRequest,
        response: TdMsg::SetActiveIDPResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::DeleteIDPRequest,
        response: TdMsg::DeleteIDPResponse,
        len: 2,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::RenameIDPRequest,
        response: TdMsg::RenameIDPResponse,
        len: 2,
        cargo: [0, 1, 0, 0, 0],
    },
    AckEntry {
        request: TdMsg::SetDexcomG7PairingCodeRequest,
        response: TdMsg::SetDexcomG7PairingCodeResponse,
        len: 2,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::SetG6TransmitterIdRequest,
        response: TdMsg::SetG6TransmitterIdResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::StartDexcomG6SensorSessionRequest,
        response: TdMsg::StartDexcomG6SensorSessionResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::StopDexcomCGMSensorSessionRequest,
        response: TdMsg::StopDexcomCGMSensorSessionResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::CgmHighLowAlertRequest,
        response: TdMsg::CgmHighLowAlertResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::CgmRiseFallAlertRequest,
        response: TdMsg::CgmRiseFallAlertResponse,
        len: 1,
        cargo: [0; 5],
    },
    AckEntry {
        request: TdMsg::CgmOutOfRangeAlertRequest,
        response: TdMsg::CgmOutOfRangeAlertResponse,
        len: 1,
        cargo: [0; 5],
    },
];

pub fn is_control_handler(id: TdMsg) -> bool {
    matches!(
        id,
        TdMsg::BolusPermissionRequest
            | TdMsg::BolusCalcDataSnapshotRequest
            | TdMsg::InitiateBolusRequest
            | TdMsg::CancelBolusRequest
            | TdMsg::SetTempRateRequest
            | TdMsg::StopTempRateRequest
            | TdMsg::SuspendPumpingRequest
            | TdMsg::ResumePumpingRequest
            | TdMsg::ChangeTimeDateRequest
            | TdMsg::DismissNotificationRequest
            | TdMsg::SetSensorTypeRequest
            | TdMsg::StreamDataReadinessRequest
    ) || ACKNOWLEDGED.iter().any(|e| e.request == id)
}

impl TandemPump {
    #[inline]
    fn busy(&self) -> bool {
        self.st.bolus_active || self.st.suspended
    }

    fn reply_set_temp_rate(
        &mut self,
        io: &mut dyn TandemIo,
        rq: &TdRequest<'_>,
        status: u8,
        temp_rate_id: u16,
    ) {
        let mut cargo = [0u8; SetTempRateResponse::SIZE];
        cargo[0] = status;
        cargo[1..3].copy_from_slice(&temp_rate_id.to_le_bytes());
        self.reply(io, rq, TdMsg::SetTempRateResponse, &cargo);
    }

    pub fn dispatch_control(&mut self, io: &mut dyn TandemIo, rq: &TdRequest<'_>) -> Option<bool> {
        match rq.id {
            TdMsg::BolusPermissionRequest => {
                let m = if self.busy() {
                    BolusPermissionResponse {
                        status: 1,
                        nack_reason_id: NACK_INVALID_PUMPING_STATE,
                        ..Default::default()
                    }
                } else {
                    self.st.next_bolus_id += 1;
                    self.changed();
                    BolusPermissionResponse {
                        bolus_id: self.st.next_bolus_id as u16,
                        ..Default::default()
                    }
                };
                let mut cargo = [0u8; BolusPermissionResponse::SIZE];
                let n = m.encode(&mut cargo);
                self.reply(io, rq, TdMsg::BolusPermissionResponse, &cargo[..n]);
            }
            TdMsg::BolusCalcDataSnapshotRequest => {
                self.st.next_bolus_id += 1;
                self.changed();
                let iob = libm::round(self.iob_displayed(io) * 1000.0) as i64 as u32;
                let m = BolusCalcDataSnapshotResponse {
                    correction_factor: 50,
                    iob,
                    cartridge_remaining_insulin: 20_000,
                    target_bg: 100,
                    isf: 50,
                    carb_entry_enabled: true,
                    carb_ratio: 12_000,
                    max_bolus_amount: 25_000,
                    max_bolus_hourly_total: 25_000,
                    is_autopop_allowed: true,
                    ..Default::default()
                };
                let mut cargo = [0u8; BolusCalcDataSnapshotResponse::SIZE];
                let n = m.encode(&mut cargo);
                self.reply(io, rq, TdMsg::BolusCalcDataSnapshotResponse, &cargo[..n]);
            }
            TdMsg::InitiateBolusRequest => {
                let Some(m) = InitiateBolusRequest::parse(rq.cargo) else {
                    return Some(true);
                };
                if m.total_volume == 0 {
                    return Some(true);
                }
                let resp = if m.total_volume > self.st.max_bolus || self.busy() {
                    InitiateBolusResponse {
                        status: 1,
                        bolus_id: m.bolus_id,
                        status_type_id: 1,
                    }
                } else {
                    self.bolus_start(
                        io,
                        u32::from(m.bolus_id),
                        m.total_volume,
                        m.bolus_type_bitmask,
                    );
                    InitiateBolusResponse {
                        status: 0,
                        bolus_id: m.bolus_id,
                        status_type_id: 0,
                    }
                };
                let mut cargo = [0u8; InitiateBolusResponse::SIZE];
                let n = resp.encode(&mut cargo);
                self.reply(io, rq, TdMsg::InitiateBolusResponse, &cargo[..n]);
            }
            TdMsg::CancelBolusRequest => {
                if self.bolus_stop(io) {
                    self.qualifying_event(io, TD_QE_BOLUS_CHANGE);
                }
                let resp = CancelBolusResponse {
                    status_id: 0,
                    bolus_id: self.st.bolus_id as u16,
                    ..Default::default()
                };
                let mut cargo = [0u8; CancelBolusResponse::SIZE];
                let n = resp.encode(&mut cargo);
                self.reply(io, rq, TdMsg::CancelBolusResponse, &cargo[..n]);
            }
            TdMsg::SetTempRateRequest => {
                let minutes =
                    (u32::from_le_bytes([rq.cargo[0], rq.cargo[1], rq.cargo[2], rq.cargo[3]])
                        / 1000
                        / 60) as i32;
                let percent = u16::from_le_bytes([rq.cargo[4], rq.cargo[5]]);
                let rate = self.profile_rate() * f64::from(percent) / 100.0;
                if percent > TEMP_RATE_PERCENT_MAX
                    || !(TEMP_RATE_MINUTES_MIN..=TEMP_RATE_MINUTES_MAX).contains(&minutes)
                    || self.st.closed_loop
                    || self.st.temp_active
                    || (percent > 0 && libm::round(rate * 1000.0) < TEMP_RATE_MINIMUM)
                    || libm::round(rate * 1000.0) > f64::from(self.st.max_basal)
                {
                    self.reply_set_temp_rate(io, rq, 1, 0);
                } else {
                    self.st.next_temp_rate_id += 1;
                    let id = self.st.next_temp_rate_id;
                    self.temp_rate_set(io, percent as u8, minutes, id);
                    self.reply_set_temp_rate(io, rq, 0, id);
                }
            }
            TdMsg::StopTempRateRequest => {
                let id = self.st.temp_rate_id;
                self.temp_rate_stop(io);
                let resp = StopTempRateResponse {
                    status: 0,
                    temp_rate_id: id,
                };
                let mut cargo = [0u8; StopTempRateResponse::SIZE];
                let n = resp.encode(&mut cargo);
                self.reply(io, rq, TdMsg::StopTempRateResponse, &cargo[..n]);
            }
            TdMsg::SuspendPumpingRequest => {
                self.suspend(io);
                self.reply_status(io, rq, TdMsg::SuspendPumpingResponse, 0);
            }
            TdMsg::ResumePumpingRequest => {
                let blocking = (1u64 << TD_ALARM_RESUME_PUMP) | (1u64 << TD_ALARM_RESUME_PUMP2);
                if self.st.suspended && (self.note_bits(TdNote::Alarm) & blocking) != 0 {
                    self.reply_status(io, rq, TdMsg::ResumePumpingResponse, 1);
                } else {
                    self.resume(io);
                    self.reply_status(io, rq, TdMsg::ResumePumpingResponse, 0);
                }
            }
            TdMsg::ChangeTimeDateRequest => {
                let Some(m) = ChangeTimeDateRequest::parse(rq.cargo) else {
                    return Some(true);
                };
                if m.tandem_epoch_time == 0 {
                    return Some(true);
                }
                let prior = self.pump_time(io);
                self.st.clock_adjust_s = self
                    .st
                    .clock_adjust_s
                    .wrapping_add((i64::from(m.tandem_epoch_time) - i64::from(prior)) as i32);
                let after = self.pump_time(io);
                self.history_clock_set(io, prior, after);
                self.changed();
                self.reply_status(io, rq, TdMsg::ChangeTimeDateResponse, 0);
            }
            TdMsg::DismissNotificationRequest => {
                let Some(m) = DismissNotificationRequest::parse(rq.cargo) else {
                    return Some(true);
                };
                if m.notification_type_id >= (TdNote::Malfunction as u8) - 1
                    || m.notification_id > 63
                {
                    self.reply_status(io, rq, TdMsg::DismissNotificationResponse, 1);
                } else {
                    let cat = TdNote::from_u8(m.notification_type_id + 1).unwrap_or(TdNote::None);
                    self.note_clear(io, cat, m.notification_id as u8);
                    self.reply_status(io, rq, TdMsg::DismissNotificationResponse, 0);
                }
            }
            TdMsg::SetSensorTypeRequest => {
                self.st.cgm_sensor_type = rq.cargo[0];
                self.changed();
                let resp = SetSensorTypeResponse {
                    status: 0,
                    ..Default::default()
                };
                let mut cargo = [0u8; SetSensorTypeResponse::SIZE];
                let n = resp.encode(&mut cargo);
                self.reply(io, rq, TdMsg::SetSensorTypeResponse, &cargo[..n]);
            }
            TdMsg::StreamDataReadinessRequest => {
                let resp = StreamDataReadinessResponse {
                    freestyle_libre2_readiness_id: 0,
                    ..Default::default()
                };
                let mut cargo = [0u8; StreamDataReadinessResponse::SIZE];
                let n = resp.encode(&mut cargo);
                self.reply(io, rq, TdMsg::StreamDataReadinessResponse, &cargo[..n]);
            }
            _ => {
                if let Some(entry) = ACKNOWLEDGED.iter().find(|e| e.request == rq.id) {
                    self.reply(
                        io,
                        rq,
                        entry.response,
                        &entry.cargo[..usize::from(entry.len)],
                    );
                    return Some(true);
                }
                return None;
            }
        }
        Some(true)
    }
}
