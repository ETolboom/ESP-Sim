//! Simulated Omnipod DASH / Omnipod 5 pod state machine and control panel API.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::command::{
    dash_cmd_mutates, dash_cmd_parse, dash_cmd_response_hardcoded, DashCmd,
    DASH_CMD_CNFG_DELIV_FLAG, DASH_CMD_DEACTIVATE, DASH_CMD_GET_STATUS, DASH_CMD_GET_VERSION,
    DASH_CMD_PROGRAM_ALERTS, DASH_CMD_PROGRAM_INSULIN, DASH_CMD_SET_UNIQUE_ID,
    DASH_CMD_SILENCE_ALERTS, DASH_CMD_STOP_DELIVERY,
};
use crate::eap::DashEap;
use crate::link::{
    dash_link_read_cmd, dash_link_read_msg, dash_link_write_msg, dash_link_write_raw,
    DashLinkStatus,
};
use crate::message::{dash_decrypt_msg, dash_encrypt_raw};
#[cfg(feature = "o5")]
use crate::o5::{dash_o5_aid, DashO5Pair};
use crate::pair::DashPair;
use crate::response::{
    dash_rsp_detailed, dash_rsp_general, dash_rsp_message, dash_rsp_nack, dash_rsp_set_unique_id,
    dash_rsp_type1, dash_rsp_type3, dash_rsp_type46, dash_rsp_type5, dash_rsp_type50,
    dash_rsp_type51, dash_rsp_version, DashStatus,
};
#[cfg(feature = "o5")]
use crate::DASH_MSG_PAIRING;
use crate::{
    dash_state_fresh, DashAdv, DashCrash, DashIo, DashMsg, DashPanelIo, DashPodType, DashShared,
    DashState, DashStateLock, DASH_MSG_MAX, DASH_PROGRESS_BASAL_INITIALIZED,
    DASH_PROGRESS_INSERTING_CANNULA, DASH_PROGRESS_PAIRING_COMPLETED, DASH_PROGRESS_PRIMING,
    DASH_PROGRESS_PRIMING_COMPLETED, DASH_PROGRESS_REMINDER_INITIALIZED,
    DASH_PROGRESS_RUNNING_ABOVE_50U, DASH_PROGRESS_RUNNING_BELOW_50U, DASH_WAIT_FOREVER,
};

const SETUP_WAIT_MS: u32 = 60_000;
const COMMAND_WAIT_MS: u32 = 3 * 60_000;

/// Howard Hinnant's `civil_from_days`: converts days since 1970-01-01 to `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (y + i64::from(m <= 2), m as u8, d as u8)
}

fn breakdown_ms(ms: i64) -> (i64, u8, u8, u8, u8, u8, u16) {
    let secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000) as u16;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = (sod / 3600) as u8;
    let minute = ((sod % 3600) / 60) as u8;
    let second = (sod % 60) as u8;
    (year, month, day, hour, minute, second, millis)
}

fn iso_time(ms: i64) -> String {
    if ms == 0 {
        return String::from("0001-01-01T00:00:00Z");
    }
    let (year, month, day, hour, minute, second, millis) = breakdown_ms(ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn minutes_active(st: &DashState, now_ms: i64) -> u16 {
    let d = now_ms - st.activation_ms;
    if d <= 0 {
        return 0;
    }
    let m = (d + 30_000) / 60_000;
    m.min(0xffff) as u16
}

fn bolus_remaining(st: &DashState, now_ms: i64) -> u16 {
    if st.bolus_end_ms <= now_ms {
        return 0;
    }
    let secs = (st.bolus_end_ms - now_ms + 1000) / 1000;
    let per = if st.progress > DASH_PROGRESS_INSERTING_CANNULA {
        2
    } else {
        1
    };
    (secs / per) as u16
}

/// The 9 16-bit service UUIDs a DASH pod advertises.
pub fn dash_advertised_services(id: Option<&[u8; 4]>, fault: u8, alerts: u8) -> [u16; 9] {
    let (one, two, second) = match id {
        Some(id) => (
            u16::from_be_bytes([id[0], id[1]]),
            u16::from_be_bytes([id[2], id[3]]),
            if fault != 0 {
                0xc00a
            } else if alerts != 0 {
                0xc005
            } else {
                0xc001
            },
        ),
        None => (0xffff, 0xfffe, 0x2470),
    };
    [
        0x4024, second, 0x000a, one, two, 0x0814, 0x6db1, 0x0006, 0xe451,
    ]
}

/// The pod's iBeacon-shaped manufacturer data (25 bytes).
pub fn dash_manufacturer_data(fault: u8, alerts: u8) -> [u8; 25] {
    let mut out = [0u8; 25];
    out[0] = 0x4c;
    out[1] = 0x00;
    out[2] = 0x02;
    out[3] = 0x15;
    out[19] = if fault != 0 { fault } else { 0x02 };
    out[20] = fault;
    out[21] = alerts;
    out[24] = 0xc5;
    out
}

fn advertise_locked(sh: &mut DashShared, io: &mut dyn DashPanelIo, force: bool) {
    if !force && sh.adv_valid && sh.adv_fault == sh.st.fault && sh.adv_alerts == sh.st.alerts {
        return;
    }
    sh.adv_valid = true;
    sh.adv_fault = sh.st.fault;
    sh.adv_alerts = sh.st.alerts;
    let adv = DashAdv {
        pod_type: sh.st.pod_type,
        id: sh.st.has_id.then_some(sh.st.id),
        pdm_id: sh.st.o5_has_pdm_id.then_some(sh.st.o5_pdm_id),
        fault: sh.st.fault,
        alerts: sh.st.alerts,
    };
    io.advertise(&adv);
}

fn save_locked(sh: &mut DashShared, io: &mut dyn DashPanelIo) {
    sh.st.saved_ms = io.now_ms();
    io.save(&sh.st);
}

fn set_connected<L: DashStateLock>(lock: &L, connected: bool) {
    lock.with_state(|sh| sh.connected = connected);
}

fn is_o5_locked<L: DashStateLock>(lock: &L) -> bool {
    lock.with_state(|sh| sh.st.pod_type == DashPodType::O5 as u8)
}

fn start_over(io: &mut dyn DashIo, why: &str) -> DashLinkStatus {
    io.log('E', &format!("{why}; hanging up"));
    io.disconnect();
    DashLinkStatus::Error
}

fn read_setup<L: DashStateLock>(
    lock: &L,
    io: &mut dyn DashIo,
) -> (DashLinkStatus, Option<DashMsg>) {
    let o5 = is_o5_locked(lock);
    loop {
        let (r, m) = dash_link_read_msg(o5, io, &mut |c| set_connected(lock, c), SETUP_WAIT_MS);
        if r == DashLinkStatus::Timeout {
            continue;
        }
        if r == DashLinkStatus::Reconnect {
            io.log('I', "new connection: starting over");
        }
        return (r, m);
    }
}

fn write_setup<L: DashStateLock>(lock: &L, io: &mut dyn DashIo, m: &DashMsg) -> DashLinkStatus {
    let o5 = is_o5_locked(lock);
    let r = dash_link_write_msg(o5, io, &mut |c| set_connected(lock, c), m);
    if r == DashLinkStatus::Error {
        io.log('W', "a setup message was not delivered");
        return DashLinkStatus::Ok;
    }
    r
}

fn clear_alerts(st: &mut DashState, mask: u8) {
    st.alerts &= !mask;
    for (i, time) in st.trigger_times.iter_mut().enumerate() {
        if (mask & (1u8 << i)) != 0 {
            *time = 0;
        }
    }
}

fn handle_command(sh: &mut DashShared, io: &mut dyn DashIo, c: &DashCmd, t: i64) {
    let st = &mut sh.st;
    if st.progress == DASH_PROGRESS_PRIMING && st.bolus_end_ms < t {
        io.log('I', "priming finished");
        st.progress = DASH_PROGRESS_PRIMING_COMPLETED;
    }
    if st.progress == DASH_PROGRESS_INSERTING_CANNULA && st.bolus_end_ms < t {
        io.log('I', "cannula inserted: running");
        st.progress = DASH_PROGRESS_RUNNING_ABOVE_50U;
    }
    if st.progress == DASH_PROGRESS_RUNNING_ABOVE_50U && st.reservoir <= 1000 {
        st.progress = DASH_PROGRESS_RUNNING_BELOW_50U;
    }

    if sh.crash_next == DashCrash::Before && dash_cmd_mutates(c) {
        io.log(
            'E',
            &format!("crashing before processing command with sequence {}", c.seq),
        );
        io.crash();
    }

    match c.cmd_type {
        DASH_CMD_GET_VERSION => {
            st.progress = DASH_PROGRESS_REMINDER_INITIALIZED;
        }
        DASH_CMD_SET_UNIQUE_ID => {
            st.progress = DASH_PROGRESS_PAIRING_COMPLETED;
        }
        DASH_CMD_SILENCE_ALERTS | DASH_CMD_PROGRAM_ALERTS => {
            clear_alerts(st, c.alert_mask);
        }
        DASH_CMD_PROGRAM_INSULIN => {
            if st.progress < DASH_PROGRESS_PRIMING {
                st.progress = DASH_PROGRESS_PRIMING;
            } else if st.progress < DASH_PROGRESS_BASAL_INITIALIZED {
                st.progress = DASH_PROGRESS_BASAL_INITIALIZED;
            } else if st.progress < DASH_PROGRESS_INSERTING_CANNULA {
                st.progress = DASH_PROGRESS_INSERTING_CANNULA;
            }
            if c.table_num == 0 {
                st.basal_active = true;
            }
            if c.table_num == 1 {
                st.temp_basal_end_ms = t + i64::from(c.duration) * 30 * 60_000;
            }
            if c.table_num == 2 {
                st.delivered = st.delivered.wrapping_add(c.pulses);
                st.reservoir = st.reservoir.wrapping_sub(c.pulses);
                let per = if st.progress >= DASH_PROGRESS_RUNNING_ABOVE_50U {
                    2000
                } else {
                    1000
                };
                st.bolus_end_ms = t + i64::from(c.pulses) * per;
            }
        }
        DASH_CMD_STOP_DELIVERY => {
            if c.stop_bolus {
                st.extended_bolus_active = false;
            }
            if c.stop_temp_basal {
                st.temp_basal_end_ms = 0;
            }
            if c.stop_basal {
                st.basal_active = false;
            }
        }
        _ => {}
    }

    if dash_cmd_mutates(c) {
        st.last_prog_seq = c.seq;
        if sh.crash_next == DashCrash::After {
            save_locked(sh, io);
            io.log(
                'E',
                &format!("crashing after processing command with sequence {}", c.seq),
            );
            io.crash();
        }
    }
}

fn status_fields(st: &DashState, t: i64) -> DashStatus {
    DashStatus {
        last_prog_seq: st.last_prog_seq,
        reservoir: st.reservoir,
        alerts: st.alerts,
        bolus_active: st.bolus_end_ms > t,
        temp_basal_active: st.temp_basal_end_ms > t,
        basal_active: st.basal_active,
        extended_bolus_active: st.extended_bolus_active,
        progress: st.progress,
        delivered: st.delivered,
        bolus_remaining: bolus_remaining(st, t),
        minutes_active: minutes_active(st, t),
        fault: st.fault,
        fault_time: st.fault_time,
    }
}

fn response_body(st: &mut DashState, c: &DashCmd, t: i64, utc_offset_secs: i32) -> Vec<u8> {
    let pod_type = DashPodType::from_u8(st.pod_type);
    if dash_cmd_response_hardcoded(c) {
        return match c.cmd_type {
            DASH_CMD_GET_VERSION => dash_rsp_version(pod_type),
            DASH_CMD_SET_UNIQUE_ID => dash_rsp_set_unique_id(pod_type),
            DASH_CMD_GET_STATUS => match c.status_type {
                0x46 => dash_rsp_type46(),
                0x50 => dash_rsp_type50(),
                0x51 => dash_rsp_type51(),
                _ => dash_rsp_nack(),
            },
            DASH_CMD_DEACTIVATE | DASH_CMD_CNFG_DELIV_FLAG => {
                dash_rsp_general(&DashStatus::default())
            }
            _ => dash_rsp_nack(),
        };
    }

    if minutes_active(st, t) >= 80 * 60 && st.fault == 0 {
        st.fault = 0x1c;
    }
    let s = status_fields(st, t);
    if c.cmd_type != DASH_CMD_GET_STATUS || c.status_type == 0 || c.status_type == 7 {
        return if st.fault == 0 {
            dash_rsp_general(&s)
        } else {
            dash_rsp_detailed(&s)
        };
    }
    match c.status_type {
        1 => dash_rsp_type1(&st.trigger_times),
        2 => dash_rsp_detailed(&s),
        3 => dash_rsp_type3(st.fault, st.fault_time, s.minutes_active),
        5 => {
            let local_ms = st.activation_ms + i64::from(utc_offset_secs) * 1000;
            let (year, month, day, hour, minute, _, _) = breakdown_ms(local_ms);
            dash_rsp_type5(
                st.fault,
                st.fault_time,
                (year - 2000) as u8,
                month,
                day,
                hour,
                minute,
            )
        }
        _ => dash_rsp_nack(),
    }
}

fn send_and_take_ack<L: DashStateLock>(
    lock: &L,
    io: &mut dyn DashIo,
    m: &DashMsg,
) -> DashLinkStatus {
    let mut raw = [0u8; DASH_MSG_MAX + 32];
    let (o5, enc_len) = lock.with_state(|sh| {
        let Some(n) = m.marshal(&mut raw) else {
            return (false, None);
        };
        let Some(en) =
            dash_encrypt_raw(&sh.st.ck, &sh.st.nonce_prefix, sh.st.nonce_seq, &mut raw, n)
        else {
            return (false, None);
        };
        sh.st.nonce_seq += 1;
        save_locked(sh, io);
        (sh.st.pod_type == DashPodType::O5 as u8, Some(en))
    });
    let Some(en) = enc_len else {
        return start_over(io, "could not build the response");
    };

    let r = dash_link_write_raw(o5, io, &mut |c| set_connected(lock, c), &raw[..en]);
    if matches!(r, DashLinkStatus::Reconnect | DashLinkStatus::Stop) {
        return r;
    }

    let (r, ack_msg) = dash_link_read_msg(o5, io, &mut |c| set_connected(lock, c), COMMAND_WAIT_MS);
    let Some(mut ack) = ack_msg else {
        lock.with_state(|sh| {
            save_locked(sh, io);
            advertise_locked(sh, io, false);
        });
        io.log(
            'I',
            "no ACK for the response: the phone asks again next session",
        );
        if matches!(r, DashLinkStatus::Timeout | DashLinkStatus::Error) {
            io.disconnect();
            return DashLinkStatus::Error;
        }
        return r;
    };

    let ok = lock.with_state(|sh| {
        let mut ok = dash_decrypt_msg(&sh.st.ck, &sh.st.nonce_prefix, sh.st.nonce_seq, &mut ack);
        if ok {
            sh.st.nonce_seq += 1;
            ok = ack.payload.is_empty();
        }
        save_locked(sh, io);
        advertise_locked(sh, io, false);
        ok
    });
    if !ok {
        return start_over(io, "could not read the response's ACK");
    }
    DashLinkStatus::Ok
}

fn command_loop<L: DashStateLock>(lock: &L, io: &mut dyn DashIo) -> DashLinkStatus {
    let mut last_seq = 0u8;
    loop {
        io.log('I', "waiting for the next command");
        let o5 = is_o5_locked(lock);
        let (r, opt_m) =
            dash_link_read_msg(o5, io, &mut |c| set_connected(lock, c), COMMAND_WAIT_MS);
        if r == DashLinkStatus::Timeout {
            io.log('I', "no command for 3 minutes: hanging up");
            io.disconnect();
            return DashLinkStatus::Error;
        }
        let Some(mut m) = opt_m else {
            return r;
        };
        if m.seq == last_seq {
            continue;
        }
        last_seq = m.seq;

        let dec_ok = lock.with_state(|sh| {
            let ok = dash_decrypt_msg(&sh.st.ck, &sh.st.nonce_prefix, sh.st.nonce_seq, &mut m);
            if ok {
                sh.st.nonce_seq += 1;
            }
            ok
        });
        if !dec_ok {
            return start_over(io, "could not decrypt a command");
        }

        #[cfg(feature = "o5")]
        if o5 && !m.payload.starts_with(b"S0.0=") {
            let Some(aid) = dash_o5_aid(&m.payload) else {
                return start_over(io, "could not parse a command");
            };
            let rsp = lock.with_state(|sh| {
                sh.st.msg_seq = sh.st.msg_seq.wrapping_add(1);
                let mut rm = DashMsg::new(crate::DASH_MSG_ENCRYPTED, m.dst, m.src);
                rm.payload = aid;
                rm.seq = sh.st.msg_seq;
                rm.ack = true;
                rm.ack_num = m.seq.wrapping_add(1);
                rm.eqos = 1;
                rm
            });
            let r = send_and_take_ack(lock, io, &rsp);
            if r != DashLinkStatus::Ok {
                return r;
            }
            continue;
        }

        if m.payload.len() < 16 {
            return start_over(io, "could not parse a command");
        }
        let Some(c) = dash_cmd_parse(&m.payload) else {
            return start_over(io, "could not parse a command");
        };
        let deactivate = c.raw_type == DASH_CMD_DEACTIVATE;
        let t = io.now_ms();
        let utc_off = io.utc_offset_secs();

        let rsp = lock.with_state(|sh| {
            sh.st.cmd_seq = c.seq;
            handle_command(sh, io, &c, t);
            let body = response_body(&mut sh.st, &c, t, utc_off);
            if c.cmd_type == DASH_CMD_SET_UNIQUE_ID {
                sh.st.id = c.unique_id;
                sh.st.has_id = true;
                advertise_locked(sh, io, true);
            }
            if c.cmd_type == DASH_CMD_STOP_DELIVERY && c.stop_bolus {
                sh.st.bolus_end_ms = 0;
            }
            sh.st.msg_seq = sh.st.msg_seq.wrapping_add(1);
            sh.st.cmd_seq = sh.st.cmd_seq.wrapping_add(1);
            save_locked(sh, io);
            dash_rsp_message(
                &body,
                sh.st.cmd_seq,
                sh.st.msg_seq,
                m.seq.wrapping_add(1),
                &c.id,
                m.dst,
                m.src,
                o5,
            )
        });
        let Some(rsp) = rsp else {
            return start_over(io, "could not build the response");
        };

        let r = send_and_take_ack(lock, io, &rsp);
        if r != DashLinkStatus::Ok {
            return r;
        }

        if deactivate {
            io.log('I', "pod deactivated: it becomes a new, unpaired pod");
            dash_pod_reset(lock, io);
            io.disconnect();
            return DashLinkStatus::Error;
        }
    }
}

fn eap_aka<L: DashStateLock>(lock: &L, io: &mut dyn DashIo) -> DashLinkStatus {
    let (ltk, sqn) = lock.with_state(|sh| (sh.st.ltk, sh.st.eap_aka_seq));
    let mut e = DashEap::new(&ltk, sqn);

    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    if !e.parse_challenge(&m) {
        return start_over(io, "could not parse the EAP-AKA challenge");
    }
    let rsp = e.response();
    let r = write_setup(lock, io, &rsp);
    if r != DashLinkStatus::Ok {
        return r;
    }
    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    if !DashEap::parse_success(&m) {
        return start_over(io, "could not parse the EAP-AKA success");
    }

    let (ck, prefix) = e.session();
    lock.with_state(|sh| {
        sh.st.ck = ck;
        sh.st.nonce_prefix = prefix;
        sh.st.has_session = true;
        sh.st.nonce_seq = 1;
        sh.st.msg_seq = 1;
        sh.st.eap_aka_seq = e.sqn;
        save_locked(sh, io);
        advertise_locked(sh, io, false);
    });
    io.log('I', &format!("session established (EAP-AKA SQN {})", e.sqn));
    command_loop(lock, io)
}

fn activation<L: DashStateLock>(lock: &L, io: &mut dyn DashIo) -> DashLinkStatus {
    let mut c = DashPair::default();

    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    if !c.parse_sp1sp2(&m) {
        return start_over(io, "could not parse SP1/SP2");
    }
    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    if !c.parse_sps1(&m) {
        return start_over(io, "could not parse SPS1");
    }
    let r = write_setup(lock, io, &c.sps1());
    if r != DashLinkStatus::Ok {
        return r;
    }
    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    if !c.parse_sps2(&m) {
        return start_over(io, "could not parse SPS2");
    }
    let r = write_setup(lock, io, &c.sps2());
    if r != DashLinkStatus::Ok {
        return r;
    }
    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    if !c.parse_sp0gp0(&m) {
        return start_over(io, "could not parse SP0,GP0");
    }
    let r = write_setup(lock, io, &c.p0());
    if r != DashLinkStatus::Ok {
        return r;
    }

    lock.with_state(|sh| {
        sh.st.ltk = c.ltk;
        sh.st.paired = true;
        sh.st.eap_aka_seq = 1;
        save_locked(sh, io);
    });
    io.log('I', "paired");
    eap_aka(lock, io)
}

#[cfg(feature = "o5")]
fn activation_o5<L: DashStateLock>(lock: &L, io: &mut dyn DashIo) -> DashLinkStatus {
    let mut c = DashO5Pair {
        identity_key: lock.with_state(|sh| sh.st.o5_key),
        ..DashO5Pair::default()
    };

    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    if !c.parse_sp1sp2(&m) {
        return start_over(io, "could not parse SP1/SP2");
    }
    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    let Some(rsp) = c.sps0(&m) else {
        return start_over(io, "could not parse SPS0");
    };
    let r = write_setup(lock, io, &rsp);
    if r != DashLinkStatus::Ok {
        return r;
    }
    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    let Some(rsp) = c.sps1(&m, &mut |b| io.random(b)) else {
        return start_over(io, "could not parse SPS1");
    };
    let r = write_setup(lock, io, &rsp);
    if r != DashLinkStatus::Ok {
        return r;
    }
    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    let Some(rsp) = c.sps2_1(&m) else {
        return start_over(io, "could not parse SPS2.1");
    };
    let r = write_setup(lock, io, &rsp);
    if r != DashLinkStatus::Ok {
        return r;
    }
    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    let Some(rsp) = c.sps2(&m) else {
        return start_over(io, "could not parse SPS2");
    };
    let r = write_setup(lock, io, &rsp);
    if r != DashLinkStatus::Ok {
        return r;
    }
    let (r, opt_m) = read_setup(lock, io);
    let Some(m) = opt_m else {
        return r;
    };
    if m.payload != b"SP0,GP0" {
        return start_over(io, "expected SP0,GP0");
    }
    let mut p0 = DashMsg::new(DASH_MSG_PAIRING, c.pod_id, c.pdm_id);
    p0.sas = true;
    p0.payload
        .extend_from_slice(&[b'P', b'0', b'=', 0x00, 0x01, 0xa5]);
    let r = write_setup(lock, io, &p0);
    if r != DashLinkStatus::Ok {
        return r;
    }

    lock.with_state(|sh| {
        sh.st.ltk = c.ltk;
        sh.st.paired = true;
        sh.st.eap_aka_seq = 1;
        sh.st.o5_pdm_id = c.pdm_id;
        sh.st.o5_has_pdm_id = true;
        save_locked(sh, io);
        advertise_locked(sh, io, true);
    });
    io.log('I', "paired (Omnipod 5)");
    eap_aka(lock, io)
}

fn session<L: DashStateLock>(lock: &L, io: &mut dyn DashIo) -> DashLinkStatus {
    io.log('I', "waiting for a phone");
    let (r, pkt) = dash_link_read_cmd(io, &mut |c| set_connected(lock, c), DASH_WAIT_FOREVER);
    if r != DashLinkStatus::Ok {
        return r;
    }
    io.log(
        'I',
        &format!("first command from the phone ({} bytes)", pkt.len()),
    );
    let (paired, pod_type) = lock.with_state(|sh| (sh.st.paired, sh.st.pod_type));
    if paired {
        return eap_aka(lock, io);
    }
    #[cfg(feature = "o5")]
    if pod_type == DashPodType::O5 as u8 {
        return activation_o5(lock, io);
    }
    #[cfg(not(feature = "o5"))]
    let _ = pod_type;
    activation(lock, io)
}

/// Serves phones until `DashEvType::Stop` is received.
pub fn dash_pod_run<L: DashStateLock>(lock: &L, io: &mut dyn DashIo) {
    lock.with_state(|sh| advertise_locked(sh, io, true));
    while session(lock, io) != DashLinkStatus::Stop {}
}

// ---- control panel ----------------------------------------------------------------

pub fn dash_pod_set_reservoir<L: DashStateLock>(lock: &L, io: &mut dyn DashPanelIo, units: f64) {
    lock.with_state(|sh| {
        sh.st.reservoir = (units * 20.0) as u16;
        save_locked(sh, io);
        advertise_locked(sh, io, false);
    });
}

pub fn dash_pod_set_alerts<L: DashStateLock>(lock: &L, io: &mut dyn DashPanelIo, mask: u8) {
    let now = io.now_ms();
    lock.with_state(|sh| {
        sh.st.alerts = mask;
        let m = minutes_active(&sh.st, now);
        for (i, time) in sh.st.trigger_times.iter_mut().enumerate() {
            if (mask & (1u8 << i)) != 0 {
                *time = m;
            }
        }
        save_locked(sh, io);
        advertise_locked(sh, io, false);
    });
}

pub fn dash_pod_set_fault<L: DashStateLock>(lock: &L, io: &mut dyn DashPanelIo, fault: u8) {
    let now = io.now_ms();
    lock.with_state(|sh| {
        sh.st.fault = fault;
        sh.st.fault_time = minutes_active(&sh.st, now);
        save_locked(sh, io);
        advertise_locked(sh, io, false);
    });
}

pub fn dash_pod_set_active_time<L: DashStateLock>(
    lock: &L,
    io: &mut dyn DashPanelIo,
    minutes: i32,
) {
    let now = io.now_ms();
    lock.with_state(|sh| {
        sh.st.activation_ms = now - i64::from(minutes) * 60_000;
        save_locked(sh, io);
        advertise_locked(sh, io, false);
    });
}

pub fn dash_pod_crash_next<L: DashStateLock>(lock: &L, before_processing: bool) {
    lock.with_state(|sh| {
        sh.crash_next = if before_processing {
            DashCrash::Before
        } else {
            DashCrash::After
        };
    });
}

pub fn dash_pod_reset<L: DashStateLock>(lock: &L, io: &mut dyn DashPanelIo) {
    let now = io.now_ms();
    lock.with_state(|sh| {
        let pod_type = DashPodType::from_u8(sh.st.pod_type);
        sh.st = dash_state_fresh(now, pod_type, &mut |b| io.random(b));
        save_locked(sh, io);
        advertise_locked(sh, io, true);
    });
}

pub fn dash_pod_set_type<L: DashStateLock>(
    lock: &L,
    io: &mut dyn DashPanelIo,
    pod_type: DashPodType,
) {
    let now = io.now_ms();
    io.log(
        'I',
        &format!(
            "becoming a new {} pod",
            if pod_type == DashPodType::O5 {
                "Omnipod 5"
            } else {
                "DASH"
            }
        ),
    );
    lock.with_state(|sh| {
        sh.st = dash_state_fresh(now, pod_type, &mut |b| io.random(b));
        save_locked(sh, io);
        advertise_locked(sh, io, true);
    });
    io.disconnect();
}

fn progress_name(progress: i8) -> Option<&'static str> {
    match progress {
        0 => Some("Initial"),
        1 => Some("Memory initialized"),
        2 => Some("Reminder initialized"),
        3 => Some("Pairing completed"),
        4 => Some("Priming"),
        5 => Some("Priming completed"),
        6 => Some("Basal initialized"),
        7 => Some("Inserting cannula"),
        8 => Some("Running, above 50 U"),
        9 => Some("Running, below 50 U"),
        13 => Some("Fault"),
        14 => Some("Activation time exceeded"),
        15 => Some("Inactive"),
        _ => None,
    }
}

pub fn dash_pod_status_json<L: DashStateLock>(lock: &L, io: &dyn DashPanelIo) -> String {
    let (s, crash, connected) = lock.with_state(|sh| (sh.st.clone(), sh.crash_next, sh.connected));
    let t = io.now_ms();
    let id = if s.has_id {
        format!(
            "{:02X}{:02X}{:02X}{:02X}",
            s.id[0], s.id[1], s.id[2], s.id[3]
        )
    } else {
        String::new()
    };
    let act = iso_time(s.activation_ms);
    let tb = iso_time(s.temp_basal_end_ms);
    let prog_buf;
    let prog_name = match progress_name(s.progress) {
        Some(n) => n,
        None => {
            prog_buf = format!("{}", s.progress);
            prog_buf.as_str()
        }
    };
    let crash_s = match crash {
        DashCrash::Before => "before",
        DashCrash::After => "after",
        DashCrash::None => "",
    };
    let mut out = String::with_capacity(512);
    let _ = write!(
        out,
        "{{\"podType\":\"{}\",\"id\":\"{}\",\"paired\":{},\"connected\":{},\"progress\":{},\"progressName\":\"{}\",\
         \"reservoir\":{:.2},\"delivered\":{:.2},\"activationTime\":\"{}\",\"minutesActive\":{},\
         \"alerts\":{},\"fault\":{},\"faultMinutes\":{},\"basalActive\":{},\"tempBasalActive\":{},\
         \"tempBasalEnd\":\"{}\",\"bolusActive\":{},\"bolusRemaining\":{:.2},\"extendedBolusActive\":{},\
         \"crashNext\":\"{}\",\"msgSeq\":{},\"cmdSeq\":{},\"nonceSeq\":{},\"eapAkaSeq\":{},\
         \"lastProgSeqNum\":{}}}",
        if s.pod_type == DashPodType::O5 as u8 {
            "Omnipod 5"
        } else {
            "DASH"
        },
        id,
        s.paired,
        connected,
        s.progress,
        prog_name,
        f64::from(s.reservoir) * 0.05,
        f64::from(s.delivered) * 0.05,
        act,
        minutes_active(&s, t),
        s.alerts,
        s.fault,
        s.fault_time,
        s.basal_active,
        s.temp_basal_end_ms > t,
        tb,
        s.bolus_end_ms > t,
        f64::from(bolus_remaining(&s, t)) * 0.05,
        s.extended_bolus_active,
        crash_s,
        s.msg_seq,
        s.cmd_seq,
        s.nonce_seq,
        s.eap_aka_seq,
        s.last_prog_seq,
    );
    out
}

fn json_key<'a>(j: &'a str, key: &str) -> Option<&'a str> {
    let jb = j.as_bytes();
    let kb = key.as_bytes();
    if jb.len() < kb.len() + 2 {
        return None;
    }
    for i in 0..=(jb.len() - kb.len() - 2) {
        if jb[i] == b'"' && &jb[i + 1..i + 1 + kb.len()] == kb && jb[i + 1 + kb.len()] == b'"' {
            let mut v = &j[i + kb.len() + 2..];
            v = v.trim_start_matches([' ', '\t', '\n', '\r']);
            if let Some(rest) = v.strip_prefix(':') {
                let val = rest.trim_start_matches([' ', '\t', '\n', '\r']);
                return if val.is_empty() { None } else { Some(val) };
            }
        }
    }
    None
}

fn parse_number_prefix(s: &str) -> Option<f64> {
    let end = s
        .bytes()
        .position(|b| !matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    s[..end].parse::<f64>().ok()
}

/// Handles one control-panel JSON command (`{"command": ..., "value": ...}`).
/// Returns `Ok(())` on success, or `Err(message)`.
pub fn dash_pod_panel_command<L: DashStateLock>(
    lock: &L,
    io: &mut dyn DashPanelIo,
    json: &str,
) -> Result<(), &'static str> {
    if json.len() >= 256 {
        return Err("request too large");
    }
    let Some(c) = json_key(json, "command") else {
        return Err("command is not a string or not in msg");
    };
    let Some(after_q) = c.strip_prefix('"') else {
        return Err("command is not a string or not in msg");
    };
    let cmd_end = after_q.find('"').unwrap_or(after_q.len());
    let cmd = &after_q[..cmd_end];

    let value = json_key(json, "value").and_then(parse_number_prefix);

    let need_value = |what_err: &'static str, range_err: &'static str, lo: f64, hi: f64| {
        let Some(v) = value else {
            return Err(what_err);
        };
        if v < lo || v > hi {
            return Err(range_err);
        }
        Ok(v)
    };

    match cmd {
        "changeReservoir" => {
            let v = need_value(
                "reservoir is not a number or not in msg",
                "reservoir out of range",
                0.0,
                200.0,
            )?;
            dash_pod_set_reservoir(lock, io, v);
        }
        "setAlerts" => {
            let v = need_value(
                "alert mask is not a number or not in msg",
                "alert mask out of range",
                0.0,
                255.0,
            )?;
            dash_pod_set_alerts(lock, io, v as u8);
        }
        "setFault" => {
            let v = need_value(
                "fault is not a number or not in msg",
                "fault out of range",
                0.0,
                255.0,
            )?;
            dash_pod_set_fault(lock, io, v as u8);
        }
        "setActiveTime" => {
            let v = need_value(
                "active time in minutes is not a number or not in msg",
                "active time in minutes out of range",
                0.0,
                (100 * 60) as f64,
            )?;
            dash_pod_set_active_time(lock, io, v as i32);
        }
        "crashNextCommand" => {
            let Some(b) = json_key(json, "beforeProcessing") else {
                return Err("beforeProcessing is not a bool or not in msg");
            };
            if b.starts_with("true") {
                dash_pod_crash_next(lock, true);
            } else if b.starts_with("false") {
                dash_pod_crash_next(lock, false);
            } else {
                return Err("beforeProcessing is not a bool or not in msg");
            }
        }
        "resetPod" => {
            dash_pod_reset(lock, io);
        }
        "setPodType" => {
            let v = need_value(
                "pod type (0 DASH, 1 Omnipod 5) is not a number or not in msg",
                "pod type (0 DASH, 1 Omnipod 5) out of range",
                0.0,
                1.0,
            )?;
            let pt = if v >= 1.0 {
                DashPodType::O5
            } else {
                DashPodType::Dash
            };
            dash_pod_set_type(lock, io, pt);
        }
        _ => return Err("unknown command"),
    }
    Ok(())
}
