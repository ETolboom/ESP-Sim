//! Tandem pump status read handlers.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::msgs::*;
use crate::state::{TandemIo, TandemPump, TdNote, TdRequest, TD_IDP_NAME, TD_IDP_PROFILES_MAX};

const BASAL_MODIFIED_SUSPEND: i8 = 0x01;
const BASAL_MODIFIED_TEMP_RATE: i8 = 0x02;
const IDP_STATUS_ALL_FIELDS: i8 = 31;
const AAM_TYPE_NONE: u8 = 5;

macro_rules! encode_reply {
    ($self:expr, $io:expr, $rq:expr, $ty:ty, $msg:expr, $val:expr) => {{
        let m: $ty = $val;
        let mut cargo = [0u8; <$ty>::SIZE];
        let n = m.encode(&mut cargo);
        $self.reply($io, $rq, $msg, &cargo[..n]);
    }};
}

fn reply_zeros(p: &mut TandemPump, io: &mut dyn TandemIo, rq: &TdRequest<'_>, response: TdMsg) {
    let cargo = [0u8; 32];
    let n = usize::from(response.info().size);
    p.reply(io, rq, response, &cargo[..n]);
}

#[inline]
fn milliunits(units: f64) -> u32 {
    libm::round(units * 1000.0) as i64 as u32
}

fn set_str<const N: usize>(dst: &mut [u8; N], s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(N);
    dst[..n].copy_from_slice(&b[..n]);
}

pub fn is_status_handler(id: TdMsg) -> bool {
    matches!(
        id,
        TdMsg::BasalIQSettingsRequest
            | TdMsg::BasalIQStatusRequest
            | TdMsg::BasalIQAlertInfoRequest
            | TdMsg::CurrentEGVGuiDataRequest
            | TdMsg::CurrentEgvGuiDataV2Request
            | TdMsg::HomeScreenMirrorRequest
            | TdMsg::CGMStatusRequest
            | TdMsg::CgmStatusV2Request
            | TdMsg::CGMHardwareInfoRequest
            | TdMsg::CGMGlucoseAlertSettingsRequest
            | TdMsg::CGMOORAlertSettingsRequest
            | TdMsg::CGMRateAlertSettingsRequest
            | TdMsg::CgmSupportPackageStatusRequest
            | TdMsg::GetSavedG7PairingCodeRequest
            | TdMsg::ExtendedBolusStatusRequest
            | TdMsg::ExtendedBolusStatusV2Request
            | TdMsg::BolusPermissionChangeReasonRequest
            | TdMsg::LocalizationRequest
            | TdMsg::PumpSettingsRequest
            | TdMsg::SendTipsControlGenericTestRequest
            | TdMsg::PumpFeaturesV1Request
            | TdMsg::PumpFeaturesV2Request
            | TdMsg::PumpVersionRequest
            | TdMsg::PumpVersionBRequest
            | TdMsg::BleSoftwareInfoRequest
            | TdMsg::CommonSoftwareInfoRequest
            | TdMsg::TempRateStatusRequest
            | TdMsg::RemindersRequest
            | TdMsg::LastBGRequest
            | TdMsg::ControlIQSleepScheduleRequest
            | TdMsg::CurrentActiveIdpValuesRequest
            | TdMsg::PumpGlobalsRequest
            | TdMsg::CurrentBatteryV1Request
            | TdMsg::CurrentBatteryV2Request
            | TdMsg::InsulinStatusRequest
            | TdMsg::ControlIQIOBRequest
            | TdMsg::NonControlIQIOBRequest
            | TdMsg::CurrentBasalStatusRequest
            | TdMsg::CurrentBolusStatusRequest
            | TdMsg::LastBolusStatusRequest
            | TdMsg::LastBolusStatusV2Request
            | TdMsg::LastBolusStatusV3Request
            | TdMsg::TempRateRequest
            | TdMsg::ControlIQInfoV1Request
            | TdMsg::ControlIQInfoV2Request
            | TdMsg::GlobalMaxBolusSettingsRequest
            | TdMsg::BasalLimitSettingsRequest
            | TdMsg::ProfileStatusRequest
            | TdMsg::IDPSettingsRequest
            | TdMsg::IDPSegmentRequest
            | TdMsg::AlertStatusRequest
            | TdMsg::AlarmStatusRequest
            | TdMsg::ReminderStatusRequest
            | TdMsg::CGMAlertStatusRequest
            | TdMsg::MalfunctionStatusRequest
            | TdMsg::HighestAamRequest
            | TdMsg::ActiveAamBitsRequest
    )
}

#[derive(Default)]
struct LastBolusInfo {
    id: u32,
    timestamp: u32,
    delivered: u32,
    requested: u32,
    since_reset: u32,
    end_reason: u8,
    source: u8,
    bolus_type: u8,
    valid: bool,
}

impl TandemPump {
    fn last_bolus_info(&self, io: &dyn TandemIo) -> LastBolusInfo {
        if !self.st.last_bolus_valid {
            return LastBolusInfo::default();
        }
        LastBolusInfo {
            id: self.st.last_bolus_id,
            timestamp: self.pump_time_at(io, self.st.last_bolus_end_ms),
            delivered: (self.st.last_bolus_delivered * 1000.0) as i64 as u32,
            requested: ((f64::from(self.st.last_bolus_requested) / 1000.0) * 1000.0) as i64 as u32,
            since_reset: self.st.last_bolus_since_reset,
            end_reason: self.st.last_bolus_end_reason,
            source: self.st.last_bolus_source,
            bolus_type: self.st.last_bolus_type as u8,
            valid: true,
        }
    }

    fn reply_bits(
        &mut self,
        io: &mut dyn TandemIo,
        rq: &TdRequest<'_>,
        response: TdMsg,
        category: TdNote,
    ) {
        let cargo = self.note_bits(category).to_le_bytes();
        self.reply(io, rq, response, &cargo);
    }

    pub fn dispatch_status(&mut self, io: &mut dyn TandemIo, rq: &TdRequest<'_>) -> Option<bool> {
        match rq.id {
            TdMsg::BasalIQSettingsRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    BasalIQSettingsResponse,
                    TdMsg::BasalIQSettingsResponse,
                    BasalIQSettingsResponse {
                        hypo_minimization: 1,
                        suspend_alert: 1,
                        resume_alert: 1,
                    }
                );
            }
            TdMsg::BasalIQStatusRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    BasalIQStatusResponse,
                    TdMsg::BasalIQStatusResponse,
                    BasalIQStatusResponse {
                        delivering_therapy: true,
                        ..Default::default()
                    }
                );
            }
            TdMsg::BasalIQAlertInfoRequest => {
                reply_zeros(self, io, rq, TdMsg::BasalIQAlertInfoResponse);
            }
            TdMsg::CurrentEGVGuiDataRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    CurrentEGVGuiDataResponse,
                    TdMsg::CurrentEGVGuiDataResponse,
                    CurrentEGVGuiDataResponse {
                        cgm_reading: 120,
                        ..Default::default()
                    }
                );
            }
            TdMsg::CurrentEgvGuiDataV2Request => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    CurrentEgvGuiDataV2Response,
                    TdMsg::CurrentEgvGuiDataV2Response,
                    CurrentEgvGuiDataV2Response {
                        cgm_reading: 120,
                        ..Default::default()
                    }
                );
            }
            TdMsg::HomeScreenMirrorRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    HomeScreenMirrorResponse,
                    TdMsg::HomeScreenMirrorResponse,
                    HomeScreenMirrorResponse {
                        cgm_display_data: true,
                        ..Default::default()
                    }
                );
            }
            TdMsg::CGMStatusRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    CGMStatusResponse,
                    TdMsg::CGMStatusResponse,
                    CGMStatusResponse {
                        session_state_id: 1,
                        transmitter_battery_status_id: 1,
                        ..Default::default()
                    }
                );
            }
            TdMsg::CgmStatusV2Request => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    CgmStatusV2Response,
                    TdMsg::CgmStatusV2Response,
                    CgmStatusV2Response {
                        session_state_id: 2,
                        transmitter_battery_status_id: 3,
                        cgm_sensor_type_id: 1,
                        ..Default::default()
                    }
                );
            }
            TdMsg::CGMHardwareInfoRequest => {
                let mut m = CGMHardwareInfoResponse::default();
                set_str(&mut m.hardware_info_string, "80AB12");
                encode_reply!(
                    self,
                    io,
                    rq,
                    CGMHardwareInfoResponse,
                    TdMsg::CGMHardwareInfoResponse,
                    m
                );
            }
            TdMsg::CGMGlucoseAlertSettingsRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    CGMGlucoseAlertSettingsResponse,
                    TdMsg::CGMGlucoseAlertSettingsResponse,
                    CGMGlucoseAlertSettingsResponse {
                        high_glucose_alert_threshold: 250,
                        low_glucose_alert_threshold: 70,
                        ..Default::default()
                    }
                );
            }
            TdMsg::CGMOORAlertSettingsRequest => {
                reply_zeros(self, io, rq, TdMsg::CGMOORAlertSettingsResponse);
            }
            TdMsg::CGMRateAlertSettingsRequest => {
                reply_zeros(self, io, rq, TdMsg::CGMRateAlertSettingsResponse);
            }
            TdMsg::CgmSupportPackageStatusRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    CgmSupportPackageStatusResponse,
                    TdMsg::CgmSupportPackageStatusResponse,
                    CgmSupportPackageStatusResponse {
                        validity: true,
                        ..Default::default()
                    }
                );
            }
            TdMsg::GetSavedG7PairingCodeRequest => {
                reply_zeros(self, io, rq, TdMsg::GetSavedG7PairingCodeResponse);
            }
            TdMsg::ExtendedBolusStatusRequest => {
                reply_zeros(self, io, rq, TdMsg::ExtendedBolusStatusResponse);
            }
            TdMsg::ExtendedBolusStatusV2Request => {
                reply_zeros(self, io, rq, TdMsg::ExtendedBolusStatusV2Response);
            }
            TdMsg::BolusPermissionChangeReasonRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    BolusPermissionChangeReasonResponse,
                    TdMsg::BolusPermissionChangeReasonResponse,
                    BolusPermissionChangeReasonResponse {
                        is_acked: true,
                        current_permission_holder: true,
                        ..Default::default()
                    }
                );
            }
            TdMsg::LocalizationRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    LocalizationResponse,
                    TdMsg::LocalizationResponse,
                    LocalizationResponse {
                        languages_available_bitmask: 1,
                        ..Default::default()
                    }
                );
            }
            TdMsg::PumpSettingsRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    PumpSettingsResponse,
                    TdMsg::PumpSettingsResponse,
                    PumpSettingsResponse {
                        low_insulin_threshold: 20,
                        ..Default::default()
                    }
                );
            }
            TdMsg::SendTipsControlGenericTestRequest => {
                reply_zeros(self, io, rq, TdMsg::SendTipsControlGenericTestResponse);
            }
            TdMsg::PumpFeaturesV1Request => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    PumpFeaturesV1Response,
                    TdMsg::PumpFeaturesV1Response,
                    PumpFeaturesV1Response {
                        int_map: 0x0405,
                    }
                );
            }
            TdMsg::PumpFeaturesV2Request => {
                reply_zeros(self, io, rq, TdMsg::PumpFeaturesV2Response);
            }
            TdMsg::PumpVersionRequest => {
                let mut m = PumpVersionResponse {
                    arm_sw_ver: 3_628_697_757,
                    serial_num: 1_226_976,
                    part_num: 1_013_045,
                    pcba_sn: 232_700_077,
                    model_num: 1_004_000,
                    ..Default::default()
                };
                set_str(&mut m.pump_rev, "0");
                set_str(&mut m.pcba_rev, "0");
                encode_reply!(
                    self,
                    io,
                    rq,
                    PumpVersionResponse,
                    TdMsg::PumpVersionResponse,
                    m
                );
            }
            TdMsg::PumpVersionBRequest => {
                let mut m = PumpVersionBResponse {
                    serial_number: 123_456,
                    model_number: 1000,
                    ..Default::default()
                };
                set_str(&mut m.software_name, "1.1.1");
                set_str(&mut m.pump_revision, "A");
                set_str(&mut m.pcb_revision_number_a, "A");
                encode_reply!(
                    self,
                    io,
                    rq,
                    PumpVersionBResponse,
                    TdMsg::PumpVersionBResponse,
                    m
                );
            }
            TdMsg::BleSoftwareInfoRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    BleSoftwareInfoResponse,
                    TdMsg::BleSoftwareInfoResponse,
                    BleSoftwareInfoResponse {
                        soft_device_major_version: 1,
                        ..Default::default()
                    }
                );
            }
            TdMsg::TempRateStatusRequest => {
                reply_zeros(self, io, rq, TdMsg::TempRateStatusResponse);
            }
            TdMsg::RemindersRequest => {
                self.reply(io, rq, TdMsg::RemindersResponse, &[]);
            }
            TdMsg::ControlIQSleepScheduleRequest => {
                if !self.st.sleep_schedule_written {
                    self.reply(io, rq, TdMsg::ControlIQSleepScheduleResponse, &[]);
                }
            }
            TdMsg::LastBGRequest => {
                self.log_fmt(io, format_args!("{}: not answered", rq.id.info().name));
            }
            TdMsg::CommonSoftwareInfoRequest => {
                let mut cargo = [0u8; 59];
                let ver = b"1.0.0.0";
                cargo[..ver.len()].copy_from_slice(ver);
                cargo[30..30 + ver.len()].copy_from_slice(ver);
                self.reply(io, rq, TdMsg::CommonSoftwareInfoResponse, &cargo);
            }
            TdMsg::CurrentActiveIdpValuesRequest => {
                let mut cargo = [0u8; 10];
                cargo[0..4].copy_from_slice(&10_000u32.to_le_bytes());
                cargo[5] = 110;
                cargo[6..8].copy_from_slice(&300u16.to_le_bytes());
                cargo[8..10].copy_from_slice(&50u16.to_le_bytes());
                self.reply(io, rq, TdMsg::CurrentActiveIdpValuesResponse, &cargo);
            }
            TdMsg::PumpGlobalsRequest => {
                let st = &self.st;
                let m = PumpGlobalsResponse {
                    quick_bolus_enabled_raw: st.quick_bolus_enabled,
                    quick_bolus_increment_units: st.quick_bolus_units,
                    quick_bolus_increment_carbs: st.quick_bolus_carbs,
                    quick_bolus_entry_type: st.quick_bolus_entry_type,
                    quick_bolus_annun: st.annun_quick_bolus,
                    bolus_annun: st.annun_bolus,
                    reminder_annun: st.annun_reminder,
                    alert_annun: st.annun_alert,
                    alarm_annun: st.annun_alarm,
                    ..Default::default()
                };
                encode_reply!(
                    self,
                    io,
                    rq,
                    PumpGlobalsResponse,
                    TdMsg::PumpGlobalsResponse,
                    m
                );
            }
            TdMsg::CurrentBatteryV1Request => {
                let b = self.st.battery as i8;
                encode_reply!(
                    self,
                    io,
                    rq,
                    CurrentBatteryV1Response,
                    TdMsg::CurrentBatteryV1Response,
                    CurrentBatteryV1Response {
                        current_battery_abc: b,
                        current_battery_ibc: b,
                    }
                );
            }
            TdMsg::CurrentBatteryV2Request => {
                let b = self.st.battery as i8;
                encode_reply!(
                    self,
                    io,
                    rq,
                    CurrentBatteryV2Response,
                    TdMsg::CurrentBatteryV2Response,
                    CurrentBatteryV2Response {
                        current_battery_abc: b,
                        current_battery_ibc: b,
                        ..Default::default()
                    }
                );
            }
            TdMsg::InsulinStatusRequest => {
                encode_reply!(
                    self,
                    io,
                    rq,
                    InsulinStatusResponse,
                    TdMsg::InsulinStatusResponse,
                    InsulinStatusResponse {
                        current_insulin_amount: self.st.reservoir as i32 as u16,
                        ..Default::default()
                    }
                );
            }
            TdMsg::ControlIQIOBRequest => {
                let iob = self.iob_read(io);
                encode_reply!(
                    self,
                    io,
                    rq,
                    ControlIQIOBResponse,
                    TdMsg::ControlIQIOBResponse,
                    ControlIQIOBResponse {
                        mudaliar_iob: milliunits(iob.mudaliar),
                        time_remaining_seconds: (iob.time_remaining_ms / 1000) as u32,
                        mudaliar_total_iob: milliunits(iob.mudaliar_total),
                        swan6hr_iob: milliunits(iob.swan6hr),
                        iob_type_id: iob.iob_type as i8,
                    }
                );
            }
            TdMsg::NonControlIQIOBRequest => {
                let iob = self.iob_read(io);
                encode_reply!(
                    self,
                    io,
                    rq,
                    NonControlIQIOBResponse,
                    TdMsg::NonControlIQIOBResponse,
                    NonControlIQIOBResponse {
                        iob: milliunits(iob.mudaliar),
                        time_remaining: (iob.time_remaining_ms / 1000) as u32,
                        total_iob: milliunits(iob.mudaliar_total),
                    }
                );
            }
            TdMsg::CurrentBasalStatusRequest => {
                let profile = self.profile_rate();
                let mut current = profile;
                let mut modified = 0i8;
                if self.st.temp_active {
                    current = self.temp_rate();
                    modified = BASAL_MODIFIED_TEMP_RATE;
                }
                if self.st.suspended {
                    current = 0.0;
                    modified = BASAL_MODIFIED_SUSPEND;
                }
                encode_reply!(
                    self,
                    io,
                    rq,
                    CurrentBasalStatusResponse,
                    TdMsg::CurrentBasalStatusResponse,
                    CurrentBasalStatusResponse {
                        profile_basal_rate: (profile * 1000.0) as i32 as u32,
                        current_basal_rate: (current * 1000.0) as i32 as u32,
                        basal_modified_bitmask: modified,
                    }
                );
            }
            TdMsg::CurrentBolusStatusRequest => {
                let st = &self.st;
                if !st.bolus_active {
                    let ts = self.pump_time(io);
                    encode_reply!(
                        self,
                        io,
                        rq,
                        CurrentBolusStatusResponse,
                        TdMsg::CurrentBolusStatusResponse,
                        CurrentBolusStatusResponse {
                            timestamp: ts,
                            ..Default::default()
                        }
                    );
                } else {
                    let ts = self.pump_time_at(io, st.bolus_start_ms);
                    let m = CurrentBolusStatusResponse {
                        status_id: 1,
                        bolus_id: st.bolus_id as u16,
                        timestamp: ts,
                        requested_volume: ((f64::from(st.bolus_total) / 1000.0) * 1000.0) as i32
                            as u32,
                        bolus_source_id: st.bolus_source as i8,
                        bolus_type_bitmask: st.bolus_type,
                    };
                    encode_reply!(
                        self,
                        io,
                        rq,
                        CurrentBolusStatusResponse,
                        TdMsg::CurrentBolusStatusResponse,
                        m
                    );
                }
            }
            TdMsg::LastBolusStatusRequest => {
                let b = self.last_bolus_info(io);
                encode_reply!(
                    self,
                    io,
                    rq,
                    LastBolusStatusResponse,
                    TdMsg::LastBolusStatusResponse,
                    LastBolusStatusResponse {
                        bolus_id: b.id as u16,
                        timestamp: b.timestamp,
                        delivered_volume: b.delivered,
                        bolus_status_id: b.end_reason as i8,
                        bolus_source_id: b.source as i8,
                        bolus_type_bitmask: b.bolus_type as i8,
                        ..Default::default()
                    }
                );
            }
            TdMsg::LastBolusStatusV2Request => {
                let b = self.last_bolus_info(io);
                encode_reply!(
                    self,
                    io,
                    rq,
                    LastBolusStatusV2Response,
                    TdMsg::LastBolusStatusV2Response,
                    LastBolusStatusV2Response {
                        bolus_id: b.id as u16,
                        timestamp: b.timestamp,
                        delivered_volume: b.delivered,
                        bolus_status_id: b.end_reason as i8,
                        bolus_source_id: b.source as i8,
                        bolus_type_bitmask: b.bolus_type as i8,
                        requested_volume: b.requested,
                        ..Default::default()
                    }
                );
            }
            TdMsg::LastBolusStatusV3Request => {
                let b = self.last_bolus_info(io);
                encode_reply!(
                    self,
                    io,
                    rq,
                    LastBolusStatusV3Response,
                    TdMsg::LastBolusStatusV3Response,
                    LastBolusStatusV3Response {
                        last_bolus_type_bitmask: if b.valid { 0x01 } else { 0 },
                        standard_bolus_id: b.id as u16,
                        standard_bolus_timestamp: b.timestamp,
                        standard_bolus_delivered_volume: b.delivered,
                        standard_bolus_end_reason_id: b.end_reason,
                        standard_bolus_source_id: b.source,
                        standard_bolus_type_bitmask: b.bolus_type,
                        standard_bolus_requested_volume: b.requested,
                        standard_bolus_seconds_since_pump_reset: b.since_reset,
                        ..Default::default()
                    }
                );
            }
            TdMsg::TempRateRequest => {
                if !self.st.temp_active {
                    reply_zeros(self, io, rq, TdMsg::TempRateResponse);
                } else {
                    let timed = self.st.temp_start_ms != 0 && self.st.temp_end_ms != 0;
                    let start = self.pump_time_at(io, self.st.temp_start_ms);
                    let dur = if timed {
                        crate::state::td_seconds(self.st.temp_end_ms - self.st.temp_start_ms) as i64
                            as u32
                    } else {
                        0
                    };
                    let pct = self.st.temp_percent;
                    encode_reply!(
                        self,
                        io,
                        rq,
                        TempRateResponse,
                        TdMsg::TempRateResponse,
                        TempRateResponse {
                            active: true,
                            percentage: pct,
                            start_time_raw: start,
                            duration: dur,
                        }
                    );
                }
            }
            TdMsg::ControlIQInfoV1Request => {
                let st = &self.st;
                let m = ControlIQInfoV1Response {
                    closed_loop_enabled: st.closed_loop,
                    weight: u16::from(st.weight),
                    total_daily_insulin: st.total_daily_insulin as i8,
                    current_user_mode_type_id: st.control_iq_mode,
                    ..Default::default()
                };
                encode_reply!(
                    self,
                    io,
                    rq,
                    ControlIQInfoV1Response,
                    TdMsg::ControlIQInfoV1Response,
                    m
                );
            }
            TdMsg::ControlIQInfoV2Request => {
                let st = &self.st;
                let m = ControlIQInfoV2Response {
                    closed_loop_enabled: st.closed_loop,
                    weight: u16::from(st.weight),
                    total_daily_insulin: st.total_daily_insulin as i8,
                    current_user_mode_type_id: st.control_iq_mode,
                    ..Default::default()
                };
                encode_reply!(
                    self,
                    io,
                    rq,
                    ControlIQInfoV2Response,
                    TdMsg::ControlIQInfoV2Response,
                    m
                );
            }
            TdMsg::GlobalMaxBolusSettingsRequest => {
                let max_b = self.st.max_bolus as u16;
                let def_b = self.st.max_bolus_default as u16;
                encode_reply!(
                    self,
                    io,
                    rq,
                    GlobalMaxBolusSettingsResponse,
                    TdMsg::GlobalMaxBolusSettingsResponse,
                    GlobalMaxBolusSettingsResponse {
                        max_bolus: max_b,
                        max_bolus_default: def_b,
                    }
                );
            }
            TdMsg::BasalLimitSettingsRequest => {
                let max_b = self.st.max_basal;
                let def_b = self.st.max_basal_default;
                encode_reply!(
                    self,
                    io,
                    rq,
                    BasalLimitSettingsResponse,
                    TdMsg::BasalLimitSettingsResponse,
                    BasalLimitSettingsResponse {
                        basal_limit: max_b,
                        basal_limit_default: def_b,
                    }
                );
            }
            TdMsg::ProfileStatusRequest => {
                let mut slot = [-1i8; TD_IDP_PROFILES_MAX];
                for (i, s) in slot.iter_mut().enumerate() {
                    if i < usize::from(self.st.n_profiles) {
                        *s = self.st.profiles[i].id as i8;
                    }
                }
                let active = if self.st.n_profiles > 0 {
                    let min = self.pump_minute_at(io, io.now_ms());
                    Self::idp_segment_in_force(&self.st.profiles[0], min) as i8
                } else {
                    0
                };
                let n_prof = self.st.n_profiles as i8;
                encode_reply!(
                    self,
                    io,
                    rq,
                    ProfileStatusResponse,
                    TdMsg::ProfileStatusResponse,
                    ProfileStatusResponse {
                        number_of_profiles: n_prof,
                        idp_slot0_id: slot[0],
                        idp_slot1_id: slot[1],
                        idp_slot2_id: slot[2],
                        idp_slot3_id: slot[3],
                        idp_slot4_id: slot[4],
                        idp_slot5_id: slot[5],
                        active_segment_index: active,
                    }
                );
            }
            TdMsg::IDPSettingsRequest => {
                let Some(idx) = self.idp_find_index(rq.cargo[0]) else {
                    self.reply_error(io, rq, 0);
                    return Some(true);
                };
                let idp = self.st.profiles[idx];
                if idp.name[TD_IDP_NAME - 1] != 0 {
                    self.log_fmt(
                        io,
                        format_args!(
                            "profile {}'s name is a byte longer than IDPSettingsResponse has room for",
                            idp.id
                        ),
                    );
                    return Some(true);
                }
                let mut m = IDPSettingsResponse {
                    idpid: idp.id as i8,
                    number_of_profile_segments: idp.n_segments as i8,
                    insulin_duration: idp.insulin_duration,
                    max_bolus: idp.max_bolus,
                    carb_entry: idp.carb_entry,
                    ..Default::default()
                };
                m.name.copy_from_slice(&idp.name[..TD_IDP_NAME - 1]);
                encode_reply!(
                    self,
                    io,
                    rq,
                    IDPSettingsResponse,
                    TdMsg::IDPSettingsResponse,
                    m
                );
            }
            TdMsg::IDPSegmentRequest => {
                let Some(idx) = self.idp_find_index(rq.cargo[0]) else {
                    self.reply_error(io, rq, 0);
                    return Some(true);
                };
                let seg_idx = usize::from(rq.cargo[1]);
                let idp = self.st.profiles[idx];
                if seg_idx >= usize::from(idp.n_segments) {
                    self.reply_error(io, rq, 0);
                    return Some(true);
                }
                let s = idp.segments[seg_idx];
                encode_reply!(
                    self,
                    io,
                    rq,
                    IDPSegmentResponse,
                    TdMsg::IDPSegmentResponse,
                    IDPSegmentResponse {
                        idpid: idp.id as i8,
                        segment_index: seg_idx as i8,
                        profile_start_time: s.start_minute,
                        profile_basal_rate: s.basal_rate,
                        profile_carb_ratio: s.carb_ratio,
                        profile_target_bg: s.target_bg,
                        profile_isf: s.isf,
                        idp_status_id: IDP_STATUS_ALL_FIELDS,
                    }
                );
            }
            TdMsg::AlertStatusRequest => {
                self.reply_bits(io, rq, TdMsg::AlertStatusResponse, TdNote::Alert);
            }
            TdMsg::AlarmStatusRequest => {
                self.reply_bits(io, rq, TdMsg::AlarmStatusResponse, TdNote::Alarm);
            }
            TdMsg::ReminderStatusRequest => {
                self.reply_bits(io, rq, TdMsg::ReminderStatusResponse, TdNote::Reminder);
            }
            TdMsg::CGMAlertStatusRequest => {
                self.reply_bits(io, rq, TdMsg::CGMAlertStatusResponse, TdNote::CgmAlert);
            }
            TdMsg::MalfunctionStatusRequest => {
                self.reply_bits(
                    io,
                    rq,
                    TdMsg::MalfunctionBitmaskStatusResponse,
                    TdNote::Malfunction,
                );
            }
            TdMsg::HighestAamRequest => {
                let mut cargo = [0u8; 11];
                if let Some(a) = self.note_highest() {
                    cargo[0..4].copy_from_slice(&u32::from(a.bit).to_le_bytes());
                    cargo[4..8].copy_from_slice(&a.fault_id.to_le_bytes());
                }
                self.reply(io, rq, TdMsg::HighestAamResponse, &cargo);
            }
            TdMsg::ActiveAamBitsRequest => {
                let mut cargo = [0u8; 17];
                let mut cat = if rq.cargo[0] < (TdNote::Malfunction as u8) {
                    TdNote::from_u8(rq.cargo[0] + 1).unwrap_or(TdNote::None)
                } else {
                    TdNote::None
                };
                if cat == TdNote::None {
                    if let Some(a) = self.note_highest() {
                        cat = TdNote::from_u8(a.category).unwrap_or(TdNote::None);
                    }
                }
                cargo[16] = AAM_TYPE_NONE;
                if cat != TdNote::None {
                    let mask = self.note_bits(cat).to_le_bytes();
                    cargo[0..8].copy_from_slice(&mask);
                    cargo[8..16].copy_from_slice(&mask);
                    cargo[16] = (cat as u8) - 1;
                }
                self.reply(io, rq, TdMsg::ActiveAamBitsResponse, &cargo);
            }
            _ => return None,
        }
        Some(true)
    }
}
