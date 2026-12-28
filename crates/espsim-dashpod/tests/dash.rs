//! Host tests for the Omnipod DASH pod simulator core.
//! Ported from `test/host/test_main.c`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

mod common;
mod golden_dash;

use std::thread;
use std::time::Duration;

use common::{noop_conn, HostEnd, MutexLock};
use espsim_crypto::{ccm_decrypt, ccm_encrypt, crc32};
use espsim_dashpod::*;
use golden_dash::*;

fn put_field(m: &mut DashMsg, name: &str, v: &[u8]) {
    m.payload.extend_from_slice(name.as_bytes());
    m.payload.extend_from_slice(&(v.len() as u16).to_be_bytes());
    m.payload.extend_from_slice(v);
}

#[test]
fn test_golden_pairing() {
    let mut c = DashPair::default();
    let mut raw = [0u8; 4096];

    let mut m = DashMsg::new(DASH_MSG_PAIRING, G_PAIR_PDM_ID, G_PAIR_POD_ID);
    put_field(&mut m, "SP1=", &[0, 0, 0x10, 0x24]);
    put_field(&mut m, ",SP2=", &[0, 0, 0, 0x0a]);
    assert!(c.parse_sp1sp2(&m));

    let mut v = Vec::with_capacity(48);
    v.extend_from_slice(&G_PAIR_PDM_PUB);
    v.extend_from_slice(&G_PAIR_PDM_NONCE);
    let mut m = DashMsg::new(DASH_MSG_PAIRING, G_PAIR_PDM_ID, G_PAIR_POD_ID);
    put_field(&mut m, "SPS1=", &v);
    assert!(c.parse_sps1(&m));
    let out = c.sps1();
    let n = out.marshal(&mut raw).unwrap();
    assert_eq!(&raw[..n], G_PAIR_SPS1_RAW.as_slice());

    let mut m = DashMsg::new(DASH_MSG_PAIRING, G_PAIR_PDM_ID, G_PAIR_POD_ID);
    put_field(&mut m, "SPS2=", &G_PAIR_PDM_CONF);
    assert!(c.parse_sps2(&m));
    let out = c.sps2();
    let n = out.marshal(&mut raw).unwrap();
    assert_eq!(&raw[..n], G_PAIR_SPS2_RAW.as_slice());

    let mut m = DashMsg::new(DASH_MSG_PAIRING, G_PAIR_PDM_ID, G_PAIR_POD_ID);
    m.payload.extend_from_slice(b"SP0,GP0");
    assert!(c.parse_sp0gp0(&m));
    let out = c.p0();
    let n = out.marshal(&mut raw).unwrap();
    assert_eq!(&raw[..n], G_PAIR_P0_RAW.as_slice());
    assert_eq!(c.ltk, G_PAIR_LTK);

    let mut bad = G_PAIR_PDM_CONF;
    bad[0] ^= 1;
    let mut m = DashMsg::new(DASH_MSG_PAIRING, G_PAIR_PDM_ID, G_PAIR_POD_ID);
    put_field(&mut m, "SPS2=", &bad);
    assert!(!c.parse_sps2(&m));
}

#[test]
fn test_golden_eap() {
    let m = DashMsg::unmarshal(&G_EAP_REQ_RAW).unwrap();
    let mut e = DashEap::new(&G_PAIR_LTK, G_EAP_SQN_IN);
    assert!(e.parse_challenge(&m));
    let rsp = e.response();
    assert_eq!(rsp.payload.len(), G_EAP_RSP_LEN as usize);
    assert_eq!(rsp.payload[1], G_EAP_RSP_IDENTIFIER as u8);
    assert_eq!(&rsp.payload[12..20], G_EAP_RES.as_slice());
    assert_eq!(&rsp.payload[24..28], G_EAP_POD_IV.as_slice());
    assert_eq!(e.sqn, G_EAP_SQN_OUT);
    let (ck, prefix) = e.session();
    assert_eq!(ck, G_EAP_CK);
    assert_eq!(prefix, G_EAP_NONCE_PREFIX);

    let mut s = DashMsg::new(DASH_MSG_SESSION, G_PAIR_PDM_ID, G_PAIR_POD_ID);
    s.payload = vec![3, 0x2a, 0, 4];
    assert!(DashEap::parse_success(&s));
    s.payload[0] = 4;
    assert!(!DashEap::parse_success(&s));
}

#[test]
fn test_golden_session_crypto() {
    let mut m = DashMsg::unmarshal(&G_CMD_GETVERSION_ENC).unwrap();
    assert!(dash_decrypt_msg(&G_EAP_CK, &G_EAP_NONCE_PREFIX, 1, &mut m));
    assert_eq!(m.payload.as_slice(), G_CMD_GETVERSION_PLAIN.as_slice());

    let mut m2 = DashMsg::unmarshal(&G_CMD_GETVERSION_ENC).unwrap();
    assert!(!dash_decrypt_msg(
        &G_EAP_CK,
        &G_EAP_NONCE_PREFIX,
        2,
        &mut m2
    ));

    let c = dash_cmd_parse(&m.payload).unwrap();
    assert_eq!(c.cmd_type, DASH_CMD_GET_VERSION);
    let body = dash_rsp_version(DashPodType::Dash);
    let r = dash_rsp_message(&body, 1, 2, 3, &c.id, m.dst, m.src, false).unwrap();
    let mut raw = [0u8; 4096];
    let n = r.marshal(&mut raw).unwrap();
    assert_eq!(&raw[..n], G_RSP_VERSION_PLAIN.as_slice());
    let en = dash_encrypt_raw(&G_EAP_CK, &G_EAP_NONCE_PREFIX, 2, &mut raw, n).unwrap();
    assert_eq!(&raw[..en], G_RSP_VERSION_ENC.as_slice());
}

#[test]
fn test_golden_responses() {
    assert_eq!(
        dash_rsp_general(&DashStatus::default()).as_slice(),
        G_RSP_GENERAL_DEFAULT.as_slice()
    );

    let s = DashStatus {
        alerts: 0x82,
        bolus_active: true,
        basal_active: true,
        progress: 8,
        delivered: 0x1ab,
        bolus_remaining: 0x123,
        minutes_active: 0x0abc,
        reservoir: 3000,
        last_prog_seq: 9,
        ..DashStatus::default()
    };
    assert_eq!(
        dash_rsp_general(&s).as_slice(),
        G_RSP_GENERAL_RUNNING.as_slice()
    );

    let s = DashStatus {
        temp_basal_active: true,
        extended_bolus_active: true,
        progress: 9,
        delivered: 0x7ff,
        minutes_active: 4799,
        reservoir: 0x2a5,
        last_prog_seq: 15,
        ..DashStatus::default()
    };
    assert_eq!(
        dash_rsp_general(&s).as_slice(),
        G_RSP_GENERAL_LOW.as_slice()
    );

    let s = DashStatus {
        progress: 8,
        basal_active: true,
        bolus_active: true,
        bolus_remaining: 0x0102,
        last_prog_seq: 5,
        delivered: 0x0345,
        reservoir: 900,
        minutes_active: 0x0607,
        alerts: 0x10,
        ..DashStatus::default()
    };
    assert_eq!(
        dash_rsp_detailed(&s).as_slice(),
        G_RSP_DETAILED_OK.as_slice()
    );

    let s = DashStatus {
        progress: 8,
        bolus_active: true,
        fault: 0x14,
        fault_time: 0x0222,
        delivered: 0x0345,
        reservoir: 5000,
        minutes_active: 0x0607,
        ..DashStatus::default()
    };
    assert_eq!(
        dash_rsp_detailed(&s).as_slice(),
        G_RSP_DETAILED_FAULT.as_slice()
    );

    let trig = [1, 0x203, 0, 0, 0, 0, 0, 0xfffe];
    assert_eq!(dash_rsp_type1(&trig).as_slice(), G_RSP_TYPE1.as_slice());
    assert_eq!(
        dash_rsp_type3(0x1c, 0x1234, 0x5678).as_slice(),
        G_RSP_TYPE3.as_slice()
    );
    assert_eq!(
        dash_rsp_type5(0x1c, 0x12c0, 26, 11, 14, 10, 55).as_slice(),
        G_RSP_TYPE5.as_slice()
    );
    assert_eq!(dash_rsp_type46().as_slice(), G_RSP_TYPE46.as_slice());
    assert_eq!(dash_rsp_type50().as_slice(), G_RSP_TYPE50.as_slice());
    assert_eq!(dash_rsp_type51().as_slice(), G_RSP_TYPE51.as_slice());
    assert_eq!(dash_rsp_nack().as_slice(), G_RSP_NACK.as_slice());
    assert_eq!(
        dash_rsp_set_unique_id(DashPodType::Dash).as_slice(),
        G_RSP_SETUNIQUEID.as_slice()
    );
}

#[test]
fn test_golden_messages() {
    let a = [1, 2, 3, 4];
    let b = [5, 6, 7, 8];
    let mut raw = [0u8; 4096];

    let mut m = DashMsg::new(DASH_MSG_ENCRYPTED, a, b);
    m.payload = vec![0xaa, 0xbb];
    m.seq = 7;
    m.ack_num = 9;
    m.ack = true;
    m.eqos = 1;
    let n = m.marshal(&mut raw).unwrap();
    assert_eq!(&raw[..n], G_MSG_ACK_EQOS1.as_slice());

    let mut m = DashMsg::new(DASH_MSG_SESSION, a, b);
    m.sas = true;
    m.tfs = true;
    m.priority = true;
    m.last_message = true;
    m.gateway = true;
    m.eqos = 5;
    m.payload = (0..300).map(|i| i as u8).collect();
    let n = m.marshal(&mut raw).unwrap();
    assert_eq!(&raw[..n], G_MSG_FLAGS_LONG.as_slice());
    assert!(DashMsg::unmarshal(&raw[..n]).is_none());

    m.sas = false;
    m.tfs = false;
    m.eqos = 2;
    let n = m.marshal(&mut raw).unwrap();
    let back = DashMsg::unmarshal(&raw[..n]).unwrap();
    assert_eq!(back.payload.len(), 300);
    assert_eq!(back.msg_type, DASH_MSG_SESSION);
    assert_eq!(back.eqos, 2);
    assert!(back.gateway);
    assert_eq!(back.payload, m.payload);

    assert!(DashMsg::unmarshal(&G_MSG_ACK_EQOS1).is_none());
}

fn read_back(pkts: &[u8], want: &[u8]) {
    let mut end = HostEnd::new();
    end.push(DashEvType::Cmd, &[0]); // RTS
    let mut at = 0;
    while at < pkts.len() {
        let l = usize::from(pkts[at]);
        end.push(DashEvType::Data, &pkts[at + 1..at + 1 + l]);
        at += 1 + l;
    }
    let (r, m) = dash_link_read_msg(false, &mut end, &mut noop_conn, 1000);
    assert_eq!(r, DashLinkStatus::Ok);
    let mut raw = [0u8; 4096];
    let n = m.unwrap().marshal(&mut raw).unwrap();
    assert_eq!(&raw[..n], want);
}

#[test]
fn test_golden_fragments() {
    for &(msg, want_pkts) in G_FRAGS {
        let mut flat = Vec::new();
        dash_link_fragment(msg, &mut |pkt| {
            flat.push(pkt.len() as u8);
            flat.extend_from_slice(pkt);
        });
        assert_eq!(flat.as_slice(), want_pkts, "msg_len={}", msg.len());
        if msg.len() < 14 || msg.len() > 18 {
            read_back(want_pkts, msg);
        }
    }

    // Phone's 16-byte format: 13 bytes, then 3.
    let msg = &G_FRAG_0_MSG;
    let sum = crc32(msg).to_be_bytes();
    let mut pk = Vec::new();
    pk.push(20);
    pk.extend_from_slice(&[0, 0, sum[0], sum[1], sum[2], sum[3], 16]);
    pk.extend_from_slice(&msg[..13]);
    pk.push(5);
    pk.extend_from_slice(&[1, 3]);
    pk.extend_from_slice(&msg[13..16]);
    read_back(&pk, msg);

    // Corrupted packet triggers Fail.
    let mut flat = Vec::new();
    dash_link_fragment(&G_FRAG_40_MSG, &mut |pkt| {
        flat.push(pkt.len() as u8);
        flat.extend_from_slice(pkt);
    });
    flat[5] ^= 0xff;
    let mut frag_end = HostEnd::new();
    let sink = HostEnd::new();
    HostEnd::link(&frag_end, &sink);
    frag_end.push(DashEvType::Cmd, &[0]);
    let mut at = 0;
    while at < flat.len() {
        let l = usize::from(flat[at]);
        frag_end.push(DashEvType::Data, &flat[at + 1..at + 1 + l]);
        at += 1 + l;
    }
    let (r, _) = dash_link_read_msg(false, &mut frag_end, &mut noop_conn, 300);
    assert_eq!(r, DashLinkStatus::Timeout);
    let evs = sink.pop_all();
    assert_eq!(evs.len(), 2);
    assert_eq!(evs[0].data.as_slice(), &[1]); // CTS
    assert_eq!(evs[1].data.as_slice(), &[5]); // Fail
}

#[test]
fn test_end_to_end() {
    let mut pod_end = HostEnd::new();
    let mut phone_end = HostEnd::new();
    HostEnd::share_clock(&pod_end, &mut phone_end);
    HostEnd::link(&pod_end, &phone_end);

    let shared = DashShared::new(None, pod_end.now_ms_val(), &mut |b| pod_end.random(b));
    let lock = MutexLock::new(shared);
    let lock_t = lock.clone();
    let mut pod_end_t = pod_end.clone();

    let handle = thread::spawn(move || {
        dash_pod_run(&lock_t, &mut pod_end_t);
    });

    thread::sleep(Duration::from_millis(20));
    {
        let st = pod_end.state.lock().unwrap();
        assert!(st.adverts >= 1 && !st.adv_has_id);
    }

    let pdm_id = [0x00, 0x00, 0x10, 0x24];
    let pod_addr = [0xff, 0xff, 0xff, 0xfe];
    let mut raw = [0u8; 4096];

    let connect = |pe: &HostEnd| {
        pe.push(DashEvType::Connected, &[]);
        pe.push(DashEvType::Cmd, &[0x06, 0x01, 0x04]);
    };

    connect(&pod_end);

    // Pair
    let mut m = DashMsg::new(DASH_MSG_PAIRING, pdm_id, pod_addr);
    put_field(&mut m, "SP1=", &[0, 0, 0x10, 0x24]);
    put_field(&mut m, ",SP2=", &[0, 0, 0, 0x0a]);
    assert_eq!(
        dash_link_write_msg(false, &mut phone_end, &mut noop_conn, &m),
        DashLinkStatus::Ok
    );

    let mut v = Vec::with_capacity(48);
    v.extend_from_slice(&G_PAIR_PDM_PUB);
    v.extend_from_slice(&G_PAIR_PDM_NONCE);
    let mut m = DashMsg::new(DASH_MSG_PAIRING, pdm_id, pod_addr);
    put_field(&mut m, "SPS1=", &v);
    assert_eq!(
        dash_link_write_msg(false, &mut phone_end, &mut noop_conn, &m),
        DashLinkStatus::Ok
    );

    let (r, om) = dash_link_read_msg(false, &mut phone_end, &mut noop_conn, 3000);
    assert_eq!(r, DashLinkStatus::Ok);
    let n = om.unwrap().marshal(&mut raw).unwrap();
    assert_eq!(&raw[..n], G_PAIR_SPS1_RAW.as_slice());

    let mut m = DashMsg::new(DASH_MSG_PAIRING, pdm_id, pod_addr);
    put_field(&mut m, "SPS2=", &G_PAIR_PDM_CONF);
    assert_eq!(
        dash_link_write_msg(false, &mut phone_end, &mut noop_conn, &m),
        DashLinkStatus::Ok
    );
    let (r, om) = dash_link_read_msg(false, &mut phone_end, &mut noop_conn, 3000);
    assert_eq!(r, DashLinkStatus::Ok);
    let n = om.unwrap().marshal(&mut raw).unwrap();
    assert_eq!(&raw[..n], G_PAIR_SPS2_RAW.as_slice());

    let mut m = DashMsg::new(DASH_MSG_PAIRING, pdm_id, pod_addr);
    m.payload = b"SP0,GP0".to_vec();
    assert_eq!(
        dash_link_write_msg(false, &mut phone_end, &mut noop_conn, &m),
        DashLinkStatus::Ok
    );
    let (r, om) = dash_link_read_msg(false, &mut phone_end, &mut noop_conn, 3000);
    assert_eq!(r, DashLinkStatus::Ok);
    let n = om.unwrap().marshal(&mut raw).unwrap();
    assert_eq!(&raw[..n], G_PAIR_P0_RAW.as_slice());

    // Session
    let phone_session = |phone_end: &mut HostEnd| -> ([u8; 16], [u8; 8], u64) {
        let mut m = DashMsg::unmarshal(&G_EAP_REQ_RAW).unwrap();
        m.dst = pod_addr;
        assert_eq!(
            dash_link_write_msg(false, phone_end, &mut noop_conn, &m),
            DashLinkStatus::Ok
        );
        let (r, om) = dash_link_read_msg(false, phone_end, &mut noop_conn, 3000);
        assert_eq!(r, DashLinkStatus::Ok);
        let rsp = om.unwrap();
        assert_eq!(rsp.msg_type, DASH_MSG_SESSION);
        assert_eq!(&rsp.payload[12..20], G_EAP_RES.as_slice());

        let mut succ = DashMsg::new(DASH_MSG_SESSION, pdm_id, pod_addr);
        succ.payload = vec![3, 0x2a, 0, 4];
        assert_eq!(
            dash_link_write_msg(false, phone_end, &mut noop_conn, &succ),
            DashLinkStatus::Ok
        );
        (G_EAP_CK, G_EAP_NONCE_PREFIX, 1)
    };

    let (mut ck, mut prefix, mut nonce_seq) = phone_session(&mut phone_end);
    assert!(pod_end.wait_for(|s| s.saved.paired && s.saved.has_session));
    assert_eq!(pod_end.state.lock().unwrap().saved.ltk, G_PAIR_LTK);

    let mut msg_seq = 0u8;
    let mut cmd_seq = 0u8;

    let phone_command = |cmd: &[u8],
                         phone_end: &mut HostEnd,
                         ck: &[u8; 16],
                         prefix: &[u8; 8],
                         nonce_seq: &mut u64,
                         msg_seq: &mut u8,
                         cmd_seq: &mut u8|
     -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(&pod_addr);
        let lsf = (u16::from(*cmd_seq & 0x0f) << 10) | (cmd.len() as u16);
        inner.extend_from_slice(&lsf.to_be_bytes());
        inner.extend_from_slice(cmd);
        inner.extend_from_slice(&[0, 0]);

        let mut m = DashMsg::new(DASH_MSG_ENCRYPTED, pdm_id, pod_addr);
        m.payload.extend_from_slice(b"S0.0=");
        m.payload
            .extend_from_slice(&(inner.len() as u16).to_be_bytes());
        m.payload.extend_from_slice(&inner);
        m.payload.extend_from_slice(b",G0.0");
        *msg_seq = msg_seq.wrapping_add(1);
        m.seq = *msg_seq;
        let mut buf = [0u8; 4096];
        let n = m.marshal(&mut buf).unwrap();
        let nonce = dash_nonce(prefix, *nonce_seq, true);
        *nonce_seq += 1;
        let pt = buf[16..n].to_vec();
        let (hdr, rest) = buf.split_at_mut(16);
        ccm_encrypt(ck, &nonce, hdr, &pt, &mut rest[..n - 16 + 8]);
        assert_eq!(
            dash_link_write_raw(false, phone_end, &mut noop_conn, &buf[..n + 8]),
            DashLinkStatus::Ok
        );

        let (r, om) = dash_link_read_msg(false, phone_end, &mut noop_conn, 3000);
        assert_eq!(r, DashLinkStatus::Ok);
        let rsp = om.unwrap();
        assert_eq!(rsp.msg_type, DASH_MSG_ENCRYPTED);
        assert!(rsp.ack && rsp.ack_num == msg_seq.wrapping_add(1));
        let nonce = dash_nonce(prefix, *nonce_seq, false);
        *nonce_seq += 1;
        let mut dec = vec![0u8; rsp.payload.len()];
        let pl = ccm_decrypt(ck, &nonce, &rsp.header, &rsp.payload, &mut dec).unwrap();
        assert!(pl >= 14 && &dec[..4] == b"0.0=");
        assert_eq!(
            (u16::from_be_bytes([dec[10], dec[11]]) >> 10) as u8,
            (*cmd_seq + 1) & 0x0f
        );
        let body = dec[12..pl - 2].to_vec();

        let mut ack = DashMsg::new(DASH_MSG_ENCRYPTED, pdm_id, pod_addr);
        *msg_seq = msg_seq.wrapping_add(1);
        ack.seq = *msg_seq;
        let n = ack.marshal(&mut buf).unwrap();
        let nonce = dash_nonce(prefix, *nonce_seq, true);
        *nonce_seq += 1;
        let (hdr, rest) = buf.split_at_mut(16);
        ccm_encrypt(ck, &nonce, hdr, &[], &mut rest[..n - 16 + 8]);
        assert_eq!(
            dash_link_write_raw(false, phone_end, &mut noop_conn, &buf[..n + 8]),
            DashLinkStatus::Ok
        );
        *cmd_seq = cmd_seq.wrapping_add(2) & 0x0f;
        thread::sleep(Duration::from_millis(20));
        body
    };

    // GET_VERSION
    let body = phone_command(
        &[0x07, 0x04, 0x00, 0x00, 0x10, 0x24],
        &mut phone_end,
        &ck,
        &prefix,
        &mut nonce_seq,
        &mut msg_seq,
        &mut cmd_seq,
    );
    assert_eq!(body, dash_rsp_version(DashPodType::Dash));
    assert_eq!(
        lock.with_state(|s| s.st.progress),
        DASH_PROGRESS_REMINDER_INITIALIZED
    );

    // SET_UNIQUE_ID
    let body = phone_command(
        &[0x03, 0x13, 0x17, 0x01, 0x02, 0x03, 0, 0, 0, 0],
        &mut phone_end,
        &ck,
        &prefix,
        &mut nonce_seq,
        &mut msg_seq,
        &mut cmd_seq,
    );
    assert_eq!(body, dash_rsp_set_unique_id(DashPodType::Dash));
    {
        let st = pod_end.state.lock().unwrap();
        assert!(st.adv_has_id && st.adv_id == [0x17, 0x01, 0x02, 0x03]);
    }
    assert_eq!(
        lock.with_state(|s| s.st.progress),
        DASH_PROGRESS_PAIRING_COMPLETED
    );

    // PROGRAM_INSULIN table 2: 52-pulse prime
    let body = phone_command(
        &[
            0x1a, 0x0e, 0, 0, 0, 0, 0x02, 0, 0, 0x01, 0, 0, 0, 0x34, 0x00,
        ],
        &mut phone_end,
        &ck,
        &prefix,
        &mut nonce_seq,
        &mut msg_seq,
        &mut cmd_seq,
    );
    assert_eq!(body.len(), 10);
    assert_eq!(body[0], 0x1d);
    assert_eq!((body[1] & 0x0f) as i8, DASH_PROGRESS_PRIMING);
    assert_ne!(body[1] & 0x40, 0);
    lock.with_state(|s| {
        assert_eq!(s.st.reservoir, 3000 - 52);
        assert_eq!(s.st.delivered, 52);
    });
    let remaining = u16::from_be_bytes([body[4] & 7, body[5]]);
    assert!((51..=53).contains(&remaining));

    // GET_STATUS 0x46
    let body = phone_command(
        &[0x0e, 0x01, 0x46],
        &mut phone_end,
        &ck,
        &prefix,
        &mut nonce_seq,
        &mut msg_seq,
        &mut cmd_seq,
    );
    assert_eq!(body, dash_rsp_type46());

    // Advance past prime, set fault via panel
    pod_end.advance_clock(60_000);
    assert!(dash_pod_panel_command(
        &lock,
        &mut pod_end,
        "{\"command\":\"setFault\",\"value\":20}"
    )
    .is_ok());
    assert_eq!(pod_end.state.lock().unwrap().adv_fault, 20);
    let body = phone_command(
        &[0x0e, 0x01, 0x00],
        &mut phone_end,
        &ck,
        &prefix,
        &mut nonce_seq,
        &mut msg_seq,
        &mut cmd_seq,
    );
    assert_eq!(body.len(), 24);
    assert!(body[0] == 0x02 && body[2] == 0x02 && body[10] == 20);
    assert_eq!((body[19] & 0x0f) as i8, DASH_PROGRESS_PRIMING_COMPLETED);
    assert!(dash_pod_panel_command(
        &lock,
        &mut pod_end,
        "{\"command\":\"setFault\",\"value\":0}"
    )
    .is_ok());

    let json = dash_pod_status_json(&lock, &pod_end);
    assert!(json.contains("\"id\":\"17010203\"") && json.contains("\"paired\":true"));
    assert!(json.contains("\"progressName\":\"Priming completed\""));
    assert!(dash_pod_panel_command(&lock, &mut pod_end, "{\"command\":\"bogus\"}").is_err());
    assert!(dash_pod_panel_command(
        &lock,
        &mut pod_end,
        "{\"command\":\"changeReservoir\",\"value\":500}"
    )
    .is_err());

    // Reconnect starts a new session
    connect(&pod_end);
    thread::sleep(Duration::from_millis(50));
    let (ck2, prefix2, nonce_seq2) = phone_session(&mut phone_end);
    ck = ck2;
    prefix = prefix2;
    nonce_seq = nonce_seq2;
    thread::sleep(Duration::from_millis(50));
    let body = phone_command(
        &[0x0e, 0x01, 0x00],
        &mut phone_end,
        &ck,
        &prefix,
        &mut nonce_seq,
        &mut msg_seq,
        &mut cmd_seq,
    );
    assert_eq!(body.len(), 10);
    assert_eq!(body[0], 0x1d);

    // Unknown command gets NACK
    let body = phone_command(
        &[0x42, 0x01, 0x00],
        &mut phone_end,
        &ck,
        &prefix,
        &mut nonce_seq,
        &mut msg_seq,
        &mut cmd_seq,
    );
    assert_eq!(body, dash_rsp_nack());

    // Bad tag ends connection, not pod
    let before = pod_end.state.lock().unwrap().disconnects;
    let mut bad = DashMsg::new(DASH_MSG_ENCRYPTED, pdm_id, pod_addr);
    msg_seq = msg_seq.wrapping_add(1);
    bad.seq = msg_seq;
    bad.payload = vec![0x55; 20];
    let n = bad.marshal(&mut raw).unwrap();
    assert_eq!(
        dash_link_write_raw(false, &mut phone_end, &mut noop_conn, &raw[..n + 8]),
        DashLinkStatus::Ok
    );
    thread::sleep(Duration::from_millis(100));
    assert_eq!(pod_end.state.lock().unwrap().disconnects, before + 1);

    // Reconnect + DEACTIVATE resets pod
    connect(&pod_end);
    thread::sleep(Duration::from_millis(50));
    let (ck3, prefix3, nonce_seq3) = phone_session(&mut phone_end);
    ck = ck3;
    prefix = prefix3;
    nonce_seq = nonce_seq3;
    thread::sleep(Duration::from_millis(50));
    let body = phone_command(
        &[0x1c, 0x04, 0, 0, 0, 0],
        &mut phone_end,
        &ck,
        &prefix,
        &mut nonce_seq,
        &mut msg_seq,
        &mut cmd_seq,
    );
    assert_eq!(body.len(), 10);
    assert_eq!(body[0], 0x1d);
    assert!(pod_end.wait_for(|s| !s.saved.paired && s.saves > 0));
    assert!(!pod_end.state.lock().unwrap().adv_has_id);

    pod_end.push(DashEvType::Stop, &[]);
    handle.join().unwrap();
}
