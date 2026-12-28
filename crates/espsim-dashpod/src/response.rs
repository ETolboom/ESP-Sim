//! Captured real-pod response templates with live simulated values written in.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

use espsim_crypto::crc16_omnipod;

use crate::{DashMsg, DashPodType, DASH_MSG_ENCRYPTED, DASH_MSG_MAX};

const RESERVOIR_REPORTED_BELOW: u16 = 1000;

fn unhex_into(h: &str, out: &mut Vec<u8>) {
    out.clear();
    let b = h.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = hex_nibble(b[i]);
        let lo = hex_nibble(b[i + 1]);
        out.push((hi << 4) | lo);
        i += 2;
    }
}

#[inline]
fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DashStatus {
    pub last_prog_seq: u8,
    pub reservoir: u16,
    pub alerts: u8,
    pub bolus_active: bool,
    pub temp_basal_active: bool,
    pub basal_active: bool,
    pub extended_bolus_active: bool,
    pub progress: i8,
    pub delivered: u16,
    pub bolus_remaining: u16,
    pub minutes_active: u16,
    pub fault: u8,
    pub fault_time: u16,
}

pub fn dash_rsp_general(r: &DashStatus) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    unhex_into("1D1800A02800000463FF", &mut out);

    out[1] = (r.progress as u8) & 0x0f;
    if r.extended_bolus_active {
        out[1] |= 0x08 << 4;
    } else if r.bolus_active {
        out[1] |= 0x04 << 4;
    }
    if r.temp_basal_active {
        out[1] |= 0x02 << 4;
    } else if r.basal_active {
        out[1] |= 0x01 << 4;
    }

    out[2] = (r.delivered >> 9) as u8;
    out[3] = ((r.delivered >> 1) & 0xff) as u8;
    out[4] = (out[4] & 0xfe) | ((r.delivered & 1) << 7) as u8;
    out[4] = (out[4] & 0x87) | ((r.last_prog_seq & 0x0f) << 3);
    out[4] = (out[4] & 0xf8) | ((r.bolus_remaining >> 8) & 0x07) as u8;
    out[5] = (r.bolus_remaining & 0xff) as u8;

    out[6] = (out[6] & 0x80) | (r.alerts >> 1);
    out[7] = (out[7] & 0x7f) | (r.alerts << 7);
    out[7] = (out[7] & 0x80) | ((r.minutes_active >> 6) & 0x7f) as u8;
    out[8] = (out[8] & 0x03) | ((r.minutes_active << 2) & 0xfc) as u8;

    if r.reservoir <= RESERVOIR_REPORTED_BELOW {
        out[8] = (out[8] & 0xfc) | (r.reservoir >> 8) as u8;
        out[9] = (r.reservoir & 0xff) as u8;
    } else {
        out[8] |= 0x03;
        out[9] = 0xff;
    }
    out
}

pub fn dash_rsp_detailed(r: &DashStatus) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    unhex_into("0216020d0000000001b200000003ff01cc00000000000000", &mut out);

    if r.fault == 0 {
        out[3] = r.progress as u8;
        if r.extended_bolus_active {
            out[4] |= 0x08;
        } else if r.bolus_active {
            out[4] |= 0x04;
        }
        if r.temp_basal_active {
            out[4] |= 0x02;
        } else if r.basal_active {
            out[4] |= 0x01;
        }
    }
    out[5] = (r.bolus_remaining >> 8) as u8;
    out[6] = r.bolus_remaining as u8;
    out[7] = r.last_prog_seq;
    out[8] = (r.delivered >> 8) as u8;
    out[9] = r.delivered as u8;
    out[10] = r.fault;
    out[11] = (r.fault_time >> 8) as u8;
    out[12] = r.fault_time as u8;
    if r.reservoir <= RESERVOIR_REPORTED_BELOW {
        out[13] = (r.reservoir >> 8) as u8;
        out[14] = r.reservoir as u8;
    } else {
        out[13] = 0x03;
        out[14] = 0xff;
    }
    out[15] = (r.minutes_active >> 8) as u8;
    out[16] = r.minutes_active as u8;
    out[17] = r.alerts;
    if r.fault != 0 {
        out[19] = (r.progress as u8) & 0x0f;
        if r.bolus_active {
            out[19] |= 0x10;
        }
    }
    out
}

pub fn dash_rsp_type1(triggered: &[u16; 8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(21);
    unhex_into("021301000000000000000000000000000000000000", &mut out);
    for (i, &val) in triggered.iter().enumerate() {
        out[2 * i + 5] = (val >> 8) as u8;
        out[2 * i + 6] = val as u8;
    }
    out
}

pub fn dash_rsp_type3(fault: u8, fault_time: u16, minutes_active: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(250);
    unhex_into(
        "02f8030000000d4c043c287331002d733b003072320035733b00387232003d733b004072320045723d00487232004d723c00\
         5072330055723e00587235805d733d806073348001713e800450338009503c800c50338011513b801475328019723a801c72\
         328021723b002472330029733f002c7334003172400034723500397240003c733400417241004473340049733e004c733300\
         51733d005473330059733f805c73348061713e800074338005723d80087233800d723d801073338015733c80187334801d72\
         3d802073340025724000287336002d7241003072370035734100387337003d7243004072380045724400487238004d714300",
        &mut out,
    );
    out[3] = fault;
    out[4] = (fault_time >> 8) as u8;
    out[5] = fault_time as u8;
    out[6] = (minutes_active >> 8) as u8;
    out[7] = minutes_active as u8;
    out
}

pub fn dash_rsp_type5(
    fault: u8,
    fault_time: u16,
    year: u8,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    unhex_into("0211051c12c000000000000000000b1917100c", &mut out);
    out[3] = fault;
    out[4] = (fault_time >> 8) as u8;
    out[5] = fault_time as u8;
    out[14] = month;
    out[15] = day;
    out[16] = year;
    out[17] = hour;
    out[18] = minute;
    out
}

pub fn dash_rsp_type46() -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    unhex_into("0204460000", &mut out);
    out
}

pub fn dash_rsp_type50() -> Vec<u8> {
    let mut out = Vec::with_capacity(205);
    unhex_into(
        "02CB500F184C902A005190320054912A80599033805C902B80019133BF04912ABF099033BF0C312ABF119033BF149029BF1991\
         34BF1C91283F2190323F24902A3F2990333F2C912A3F3190353F34912A3F3991353F3C312A3F4191363F44902A3F4931343F4C\
         31293F5131343F5431293F5931353F5C312ABF613035BF643029BF0131338104312981093033810C302A811130308114312A81\
         193031011C302A012131320124312A01293133012C312A013130320134312A01393131013C312B014130320144312B0149303001",
        &mut out,
    );
    out
}

pub fn dash_rsp_type51() -> Vec<u8> {
    let mut out = Vec::with_capacity(205);
    unhex_into(
        "02CB5100324C90270151902F015490270159902F815C91268161902F810091268005902F80089028800D302F80109127801590\
         2F80189026801D902F002091270025903100289028002D9031003090280035903100389129003D3131004091280045913100\
         489027004D9030005090280055913100589128805D913180609128800190318004912980093031800C902980119130801491\
         288019912E801C9128002191320024902900299132002C9129003190330034902A00393132003C912A004190320044902B00\
         49913000",
        &mut out,
    );
    out
}

pub fn dash_rsp_nack() -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    unhex_into("0603070009", &mut out);
    out
}

pub fn dash_rsp_version(pod_type: DashPodType) -> Vec<u8> {
    let mut out = Vec::with_capacity(23);
    unhex_into("0115040A00010300040208146DB10006E45100FFFFFFFF", &mut out);
    if pod_type == DashPodType::O5 {
        out[8] = 0x05;
    }
    out
}

pub fn dash_rsp_set_unique_id(pod_type: DashPodType) -> Vec<u8> {
    let mut out = Vec::with_capacity(29);
    unhex_into(
        "011B13881008340A50040A00010300040308146DB10006E45100001091",
        &mut out,
    );
    if pod_type == DashPodType::O5 {
        out[15] = 0x05;
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn dash_rsp_message(
    body: &[u8],
    cmd_seq: u8,
    msg_seq: u8,
    ack_seq: u8,
    request_id: &[u8; 4],
    src: [u8; 4],
    dst: [u8; 4],
    with_crc: bool,
) -> Option<DashMsg> {
    let inner = 4 + 2 + body.len() + 2;
    if 6 + inner > DASH_MSG_MAX {
        return None;
    }
    let mut out = DashMsg::new(DASH_MSG_ENCRYPTED, src, dst);
    let d = &mut out.payload;
    d.reserve(6 + inner);
    d.extend_from_slice(b"0.0=");
    d.extend_from_slice(&(inner as u16).to_be_bytes());
    d.extend_from_slice(request_id);
    let header = (u16::from(cmd_seq & 0x0f) << 10) | ((body.len() as u16) & 0x03ff);
    d.extend_from_slice(&header.to_be_bytes());
    d.extend_from_slice(body);
    let crc = if with_crc {
        crc16_omnipod(&d[6..12 + body.len()])
    } else {
        0
    };
    d.extend_from_slice(&crc.to_be_bytes());
    out.seq = msg_seq;
    out.ack = true;
    out.ack_num = ack_seq;
    out.eqos = 1;
    Some(out)
}
