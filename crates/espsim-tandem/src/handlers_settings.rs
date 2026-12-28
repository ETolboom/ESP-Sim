//! Tandem pump settings write handlers (limits, Control-IQ, sounds, IDPs).
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::msgs::*;
use crate::state::{
    TandemIo, TandemPump, TdIdpProfile, TdIdpSegment, TdRequest, TD_IDP_NAME, TD_IDP_PROFILES_MAX,
    TD_IDP_SEGMENTS_MAX,
};

const IDP_OK: i8 = 0;
const IDP_REJECTED: i8 = 1;
const SEGMENT_MODIFY: u8 = 0;
const SEGMENT_CREATE: u8 = 1;
const SEGMENT_DELETE: u8 = 2;

pub fn is_settings_handler(id: TdMsg) -> bool {
    matches!(
        id,
        TdMsg::SetMaxBolusLimitRequest
            | TdMsg::SetMaxBasalLimitRequest
            | TdMsg::SetModesRequest
            | TdMsg::ChangeControlIQSettingsRequest
            | TdMsg::SetSleepScheduleRequest
            | TdMsg::SetQuickBolusSettingsRequest
            | TdMsg::SetPumpSoundsRequest
            | TdMsg::CreateIDPRequest
            | TdMsg::SetIDPSegmentRequest
    )
}

fn collides(idp: &TdIdpProfile, start_minute: u16, except: Option<usize>) -> bool {
    for i in 0..usize::from(idp.n_segments) {
        if except != Some(i) && idp.segments[i].start_minute == start_minute {
            return true;
        }
    }
    false
}

fn apply_segment(idp: &mut TdIdpProfile, op: u8, index: usize, seg: TdIdpSegment) -> i8 {
    match op {
        SEGMENT_MODIFY => {
            if index >= usize::from(idp.n_segments)
                || collides(idp, seg.start_minute, Some(index))
                || (index == 0 && seg.start_minute != 0)
            {
                return IDP_REJECTED;
            }
            idp.segments[index] = seg;
            IDP_OK
        }
        SEGMENT_CREATE => {
            if usize::from(idp.n_segments) == TD_IDP_SEGMENTS_MAX
                || collides(idp, seg.start_minute, None)
            {
                return IDP_REJECTED;
            }
            let n = usize::from(idp.n_segments);
            idp.segments[n] = seg;
            idp.n_segments += 1;
            IDP_OK
        }
        SEGMENT_DELETE => {
            if index == 0 || index >= usize::from(idp.n_segments) {
                return IDP_REJECTED;
            }
            let n = usize::from(idp.n_segments);
            idp.segments.copy_within(index + 1..n, index);
            idp.n_segments -= 1;
            IDP_OK
        }
        _ => IDP_REJECTED,
    }
}

impl TandemPump {
    pub fn dispatch_settings(&mut self, io: &mut dyn TandemIo, rq: &TdRequest<'_>) -> Option<bool> {
        match rq.id {
            TdMsg::SetMaxBolusLimitRequest => {
                self.st.max_bolus = u32::from(u16::from_le_bytes([rq.cargo[0], rq.cargo[1]]));
                self.changed();
                self.reply_status(io, rq, TdMsg::SetMaxBolusLimitResponse, 0);
            }
            TdMsg::SetMaxBasalLimitRequest => {
                self.st.max_basal = u32::from_le_bytes([
                    rq.cargo[0],
                    rq.cargo[1],
                    rq.cargo[2],
                    rq.cargo[3],
                ]);
                self.changed();
                self.reply_status(io, rq, TdMsg::SetMaxBasalLimitResponse, 0);
            }
            TdMsg::SetModesRequest => {
                self.st.control_iq_mode = rq.cargo[0] as i8;
                self.changed();
                self.reply_status(io, rq, TdMsg::SetModesResponse, 0);
            }
            TdMsg::ChangeControlIQSettingsRequest => {
                self.closed_loop_set(io, rq.cargo[0] == 1);
                let cargo = [0u8; ChangeControlIQSettingsResponse::SIZE];
                self.reply(io, rq, TdMsg::ChangeControlIQSettingsResponse, &cargo);
            }
            TdMsg::SetSleepScheduleRequest => {
                self.st.sleep_schedule_written = true;
                self.changed();
                self.reply_status(io, rq, TdMsg::SetSleepScheduleResponse, 0);
            }
            TdMsg::SetQuickBolusSettingsRequest => {
                let c = rq.cargo;
                let changed = c[6];
                if (changed & 0x01) != 0 {
                    self.st.quick_bolus_enabled = c[0] as i8;
                }
                if (changed & 0x02) != 0 {
                    self.st.quick_bolus_entry_type = c[1] as i8;
                }
                if (changed & 0x04) != 0 {
                    self.st.quick_bolus_units = u16::from_le_bytes([c[2], c[3]]);
                }
                if (changed & 0x08) != 0 {
                    self.st.quick_bolus_carbs = u16::from_le_bytes([c[4], c[5]]);
                }
                self.changed();
                self.reply_status(io, rq, TdMsg::SetQuickBolusSettingsResponse, 0);
            }
            TdMsg::SetPumpSoundsRequest => {
                let c = rq.cargo;
                let mask = c[8];
                if (mask & (1 << 1)) != 0 {
                    self.st.annun_quick_bolus = c[1] as i8;
                }
                if (mask & (1 << 2)) != 0 {
                    self.st.annun_bolus = c[2] as i8;
                }
                if (mask & (1 << 3)) != 0 {
                    self.st.annun_reminder = c[3] as i8;
                }
                if (mask & (1 << 4)) != 0 {
                    self.st.annun_alert = c[4] as i8;
                }
                if (mask & (1 << 5)) != 0 {
                    self.st.annun_alarm = c[5] as i8;
                }
                self.changed();
                self.reply_status(io, rq, TdMsg::SetPumpSoundsResponse, 0);
            }
            TdMsg::CreateIDPRequest => {
                let Some(m) = CreateIDPRequest::parse(rq.cargo) else {
                    return Some(true);
                };
                self.cycle_advance(io);
                if usize::from(self.st.n_profiles) == TD_IDP_PROFILES_MAX {
                    let resp = CreateIDPResponse {
                        status: IDP_REJECTED,
                        new_idpid: 0,
                    };
                    let mut cargo = [0u8; CreateIDPResponse::SIZE];
                    let n = resp.encode(&mut cargo);
                    self.reply(io, rq, TdMsg::CreateIDPResponse, &cargo[..n]);
                    return Some(true);
                }
                let mut id = 1u8;
                for i in 0..usize::from(self.st.n_profiles) {
                    if self.st.profiles[i].id >= id {
                        id = self.st.profiles[i].id + 1;
                    }
                }
                let source = if rq.cargo[33] == 0xff {
                    None
                } else {
                    self.idp_find_index(rq.cargo[33])
                };
                let mut idp = if let Some(sidx) = source {
                    self.st.profiles[sidx]
                } else {
                    let mut fresh = TdIdpProfile {
                        insulin_duration: m.profile_insulin_duration,
                        max_bolus: 25000,
                        carb_entry: rq.cargo[34] != 0,
                        n_segments: 1,
                        ..TdIdpProfile::default()
                    };
                    fresh.segments[0] = TdIdpSegment {
                        start_minute: 0,
                        basal_rate: m.first_segment_profile_basal_rate,
                        carb_ratio: m.first_segment_profile_carb_ratio as u32,
                        target_bg: m.first_segment_profile_target_bg,
                        isf: m.first_segment_profile_isf,
                    };
                    fresh
                };
                idp.id = id;
                idp.name.copy_from_slice(&rq.cargo[..TD_IDP_NAME]);
                let n = usize::from(self.st.n_profiles);
                self.st.profiles[n] = idp;
                self.st.n_profiles += 1;
                let min = self.pump_minute_at(io, io.now_ms());
                self.idp_follow(min);
                self.changed();
                let resp = CreateIDPResponse {
                    status: IDP_OK,
                    new_idpid: id as i8,
                };
                let mut cargo = [0u8; CreateIDPResponse::SIZE];
                let len = resp.encode(&mut cargo);
                self.reply(io, rq, TdMsg::CreateIDPResponse, &cargo[..len]);
            }
            TdMsg::SetIDPSegmentRequest => {
                let Some(m) = SetIDPSegmentRequest::parse(rq.cargo) else {
                    return Some(true);
                };
                self.cycle_advance(io);
                let idx = self.idp_find_index(rq.cargo[0]);
                let seg = TdIdpSegment {
                    start_minute: m.profile_start_time,
                    basal_rate: m.profile_basal_rate,
                    carb_ratio: m.profile_carb_ratio,
                    target_bg: m.profile_target_bg,
                    isf: m.profile_isf,
                };
                let status = if let Some(i) = idx {
                    apply_segment(
                        &mut self.st.profiles[i],
                        rq.cargo[3],
                        usize::from(rq.cargo[2]),
                        seg,
                    )
                } else {
                    IDP_REJECTED
                };
                if status == IDP_OK {
                    if idx == Some(0) {
                        let min = self.pump_minute_at(io, io.now_ms());
                        self.idp_follow(min);
                    }
                    self.changed();
                }
                let resp = SetIDPSegmentResponse {
                    status,
                    unknown: 0,
                };
                let mut cargo = [0u8; SetIDPSegmentResponse::SIZE];
                let len = resp.encode(&mut cargo);
                self.reply(io, rq, TdMsg::SetIDPSegmentResponse, &cargo[..len]);
            }
            _ => return None,
        }
        Some(true)
    }
}
