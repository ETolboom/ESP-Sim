//! Host tests for the Omnipod 5 pod simulator core.
//! Ported from `test/host/test_o5.c`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

#![cfg(feature = "o5")]

mod common;
mod golden_dash;
mod golden_o5;

use std::thread;
use std::time::Duration;

use common::{noop_conn, HostEnd, MutexLock};
use espsim_crypto::{
    ccm_decrypt, ccm_encrypt, crc16_omnipod, milenage, p256_ecdh, p256_keygen, p256_public,
    p256_sign, p256_verify,
};
use espsim_dashpod::*;
use golden_dash::G_EAP_REQ_RAW;
use golden_o5::*;

const SPKI: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

fn der(p: &[u8], tag: u8) -> (usize, usize) {
    assert_eq!(p[0], tag);
    if p[1] < 0x80 {
        (2, usize::from(p[1]))
    } else if p[1] == 0x81 {
        (3, usize::from(p[2]))
    } else if p[1] == 0x82 {
        (4, usize::from(u16::from_be_bytes([p[2], p[3]])))
    } else {
        panic!("unsupported DER len {:02x}", p[1]);
    }
}

fn der_int32(mut p: &[u8]) -> [u8; 32] {
    while p.len() > 32 && p[0] == 0 {
        p = &p[1..];
    }
    let mut out = [0u8; 32];
    out[32 - p.len()..].copy_from_slice(p);
    out
}

fn check_certificate(cert: &[u8], pub_key: &[u8; 64]) {
    let at = cert
        .windows(SPKI.len())
        .position(|w| w == SPKI)
        .expect("SPKI not found")
        + SPKI.len();
    assert_eq!(&cert[at..at + 64], pub_key.as_slice());
    let v3 = [0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08];
    assert!(cert.windows(v3.len()).any(|w| w == v3));

    let (h, len) = der(cert, 0x30);
    assert_eq!(h + len, cert.len());
    let tbs = &cert[h..];
    let (th, tlen) = der(tbs, 0x30);
    let tbs_len = th + tlen;
    let alg = &tbs[tbs_len..];
    assert_eq!(&alg[..2], &[0x30, 0x0a]);
    let bits = &alg[12..];
    let (bh, _) = der(bits, 0x03);
    assert_eq!(bits[bh], 0);
    let seq = &bits[bh + 1..];
    let (sh, _) = der(seq, 0x30);
    let (rh, rl) = der(&seq[sh..], 0x02);
    let r = der_int32(&seq[sh + rh..sh + rh + rl]);
    let (sh2, sl) = der(&seq[sh + rh + rl..], 0x02);
    let s = der_int32(&seq[sh + rh + rl + sh2..sh + rh + rl + sh2 + sl]);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r);
    sig[32..64].copy_from_slice(&s);
    assert!(p256_verify(pub_key, &tbs[..tbs_len], &sig));
}

#[test]
fn test_p256_and_certificate() {
    let mut seed = 1u8;
    let mut rng = |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            *b = seed;
            seed = seed.wrapping_add(37);
        }
    };
    let a = p256_keygen(&mut rng).unwrap();
    let b = p256_keygen(&mut rng).unwrap();
    let pa = p256_public(&a).unwrap();
    let pb = p256_public(&b).unwrap();
    assert_eq!(p256_ecdh(&a, &pb), p256_ecdh(&b, &pa));
    let sig = p256_sign(&a, b"transcript").unwrap();
    assert!(p256_verify(&pa, b"transcript", &sig));
    assert!(!p256_verify(&pa, b"transcripT", &sig));
    assert!(!p256_verify(&pb, b"transcript", &sig));
    assert!(p256_ecdh(&a, &[0x42; 64]).is_none());

    let cert = dash_o5_certificate(&a).unwrap();
    assert!(cert.len() > 200 && cert.len() < 600);
    check_certificate(&cert, &pa);
}

#[test]
fn test_aid() {
    assert_eq!(
        dash_o5_aid(b"SE255.2=1789000000").as_deref(),
        Some(&b"ES255.2=0"[..])
    );
    assert_eq!(dash_o5_aid(b"S3.9=8,G3.9").as_deref(), Some(&b"3.9=8"[..]));
    assert_eq!(
        dash_o5_aid(b"S3.7=3670015,G3.7").as_deref(),
        Some(&b"3.7=3670015"[..])
    );
    assert_eq!(
        dash_o5_aid(b"S3.2=\x00\x03\x00\x0e\x00,G3.2").as_deref(),
        Some(&b"3.2=\x00\x03\x00\x0e\x00"[..])
    );
    assert_eq!(
        dash_o5_aid(b"S3.2=a,b,G3.2").as_deref(),
        Some(&b"3.2=a,b"[..])
    );
    assert_eq!(dash_o5_aid(b"G3.11").as_deref(), Some(&b"3.11=0"[..]));
    assert_eq!(dash_o5_aid(b"G3.12").as_deref(), Some(&b"3.12=0"[..]));
    assert!(dash_o5_aid(b"S3.9=8,G3.8").is_none());
    assert!(dash_o5_aid(b"Shello").is_none());
    assert!(dash_o5_aid(b"G").is_none());
}

fn read_back_o5(pkts: &[u8]) -> Vec<u8> {
    let mut frag_end = HostEnd::new();
    let sink = HostEnd::new();
    HostEnd::link(&frag_end, &sink);
    let mut at = 0;
    while at < pkts.len() {
        let l = usize::from(u16::from_be_bytes([pkts[at], pkts[at + 1]]));
        frag_end.push(DashEvType::Data, &pkts[at + 2..at + 2 + l]);
        at += 2 + l;
    }
    let (r, m) = dash_link_read_msg(true, &mut frag_end, &mut noop_conn, 500);
    assert_eq!(r, DashLinkStatus::Ok);
    let evs = sink.pop_all();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].data.as_slice(), &[4]); // Success
    let mut out = vec![0u8; 4096];
    let n = m.unwrap().marshal(&mut out).unwrap();
    out.truncate(n);
    out
}

#[test]
fn test_packets() {
    let sizes = [
        16, 30, 237, 238, 242, 243, 244, 300, 480, 481, 485, 486, 700, 1105, 1500,
    ];
    for n in sizes {
        let mut m = DashMsg::new(DASH_MSG_PAIRING, [1, 2, 3, 4], [5, 6, 7, 8]);
        m.payload = (0..(n - 16)).map(|k| (k * 7) as u8).collect();
        let mut raw = vec![0u8; 2048];
        let rn = m.marshal(&mut raw).unwrap();
        let mut flat = Vec::new();
        dash_link_fragment_o5(&raw[..rn], &mut |pkt| {
            flat.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
            flat.extend_from_slice(pkt);
        });
        assert_eq!(read_back_o5(&flat).as_slice(), &raw[..rn]);
    }
    for &(msg, want_pkts) in O5_FRAGS {
        let mut flat = Vec::new();
        dash_link_fragment_o5(msg, &mut |pkt| {
            flat.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
            flat.extend_from_slice(pkt);
        });
        assert_eq!(flat.as_slice(), want_pkts, "o5 msg_len={}", msg.len());
    }
}

#[test]
fn test_golden_crypto() {
    assert_eq!(p256_public(&O5_POD_PRIV).unwrap(), O5_POD_PUB);
    assert_eq!(p256_public(&O5_PDM_PRIV).unwrap(), O5_PDM_PUB);
    assert_eq!(p256_ecdh(&O5_POD_PRIV, &O5_PDM_PUB).unwrap(), O5_SHARED);
    assert_eq!(DASH_O5_FIRMWARE_ID, O5_FIRMWARE_ID);

    let mut c = DashO5Pair {
        pdm_pub: O5_PDM_PUB,
        pod_pub: O5_POD_PUB,
        pdm_nonce: O5_PDM_NONCE,
        pod_nonce: O5_POD_NONCE,
        ..DashO5Pair::default()
    };
    c.derive(&O5_SHARED);
    assert_eq!(c.conf, O5_CONF);
    assert_eq!(c.ltk, O5_LTK);

    let mut buf = vec![0u8; 4096];
    let n = c.sps_nonce(true);
    assert_eq!(n, O5_SPS_NONCE_W0);
    let len = ccm_decrypt(&O5_CONF, &n, &[], &O5_CT_PHONE21, &mut buf).unwrap();
    assert_eq!(&buf[..len], O5_PHONE_CERT21.as_slice());
    dash_o5_nonce_increment(&mut c.pdm_nonce);

    let n = c.sps_nonce(false);
    assert_eq!(n, O5_SPS_NONCE_R0);
    let len = ccm_encrypt(&O5_CONF, &n, &[], &O5_POD_CERT21, &mut buf);
    assert_eq!(&buf[..len], O5_CT_POD21.as_slice());
    dash_o5_nonce_increment(&mut c.pod_nonce);

    let n = c.sps_nonce(true);
    assert_eq!(n, O5_SPS_NONCE_W1);
    let len = ccm_decrypt(&O5_CONF, &n, &[], &O5_CT_PHONE2, &mut buf).unwrap();
    assert_eq!(&buf[..len], O5_PHONE_CERT2.as_slice());
    dash_o5_nonce_increment(&mut c.pdm_nonce);

    assert_eq!(c.pod_transcript(), O5_POD_TRANSCRIPT);

    let n = c.sps_nonce(false);
    assert_eq!(n, O5_SPS_NONCE_R1);
    let len = ccm_encrypt(&O5_CONF, &n, &[], &O5_POD_CERT2, &mut buf);
    assert_eq!(&buf[..len], O5_CT_POD2.as_slice());

    assert_eq!(
        crc16_omnipod(b"\x1d\x18\x00\xa0\x28\x00\x00\x04\x63\xff"),
        O5_CRC16_0 as u16
    );
    let mut m = DashMsg::unmarshal(&O5_SIGNED_CMD).unwrap();
    assert!(m.msg_type == DASH_MSG_ENCRYPTED_SIGNED && m.signed && m.eqos == 1 && m.seq == 9);
    assert!(dash_decrypt_msg(&O5_CK, &O5_NONCE_PREFIX, 5, &mut m));
    assert_eq!(m.payload.as_slice(), O5_SIGNED_CMD_PLAIN.as_slice());
    let cmd = dash_cmd_parse(&m.payload).unwrap();
    assert_eq!(cmd.cmd_type, DASH_CMD_STOP_DELIVERY);

    let aids: [(&[u8], &str); 8] = [
        (&O5_AID_UTC, O5_AID_UTC_PREFIX),
        (&O5_AID_TDI, O5_AID_TDI_PREFIX),
        (&O5_AID_TARGET, O5_AID_TARGET_PREFIX),
        (&O5_AID_DIA, O5_AID_DIA_PREFIX),
        (&O5_AID_EGV, O5_AID_EGV_PREFIX),
        (&O5_AID_HISTORY, O5_AID_HISTORY_PREFIX),
        (&O5_AID_STATUS, O5_AID_STATUS_PREFIX),
        (&O5_AID_UNIFIED, O5_AID_UNIFIED_PREFIX),
    ];
    for (cmd, prefix) in aids {
        let out = dash_o5_aid(cmd).unwrap();
        assert!(out.starts_with(prefix.as_bytes()));
    }
}

fn field<'a>(m: &'a DashMsg, key: &str) -> &'a [u8] {
    let kb = key.as_bytes();
    assert!(m.payload.starts_with(kb));
    let l = usize::from(u16::from_be_bytes([
        m.payload[kb.len()],
        m.payload[kb.len() + 1],
    ]));
    &m.payload[kb.len() + 2..kb.len() + 2 + l]
}

#[test]
fn test_o5_end_to_end() {
    let mut pod_end = HostEnd::new();
    let mut phone_end = HostEnd::new();
    HostEnd::share_clock(&pod_end, &mut phone_end);
    HostEnd::link(&pod_end, &phone_end);

    let shared = DashShared::new(None, pod_end.now_ms_val(), &mut |b| pod_end.random(b));
    let lock = MutexLock::new(shared);
    dash_pod_set_type(&lock, &mut pod_end, DashPodType::O5);
    {
        let st = pod_end.state.lock().unwrap();
        assert_eq!(st.adv_type, DashPodType::O5 as u8);
        assert!(!st.adv_has_pdm_id);
    }
    let identity = p256_public(&lock.with_state(|s| s.st.o5_key)).unwrap();
    pod_end.plan_random(&O5_POD_PRIV, &O5_POD_NONCE);

    let lock_t = lock.clone();
    let mut pod_end_t = pod_end.clone();
    let handle = thread::spawn(move || {
        dash_pod_run(&lock_t, &mut pod_end_t);
    });

    pod_end.push(DashEvType::Connected, &[]);
    pod_end.push(DashEvType::Cmd, &[0x06, 0x01, 0x04, 0x17, 0x00, 0x2c, 0x00]);

    let send_raw = |pe: &mut HostEnd, raw: &[u8]| {
        assert_eq!(
            dash_link_write_raw(true, pe, &mut noop_conn, raw),
            DashLinkStatus::Ok
        );
    };
    let recv_msg = |pe: &mut HostEnd| -> DashMsg {
        let (r, om) = dash_link_read_msg(true, pe, &mut noop_conn, 3000);
        assert_eq!(r, DashLinkStatus::Ok);
        om.unwrap()
    };

    send_raw(&mut phone_end, &O5_MSG_SP1SP2);
    send_raw(&mut phone_end, &O5_MSG_SPS0);
    let m = recv_msg(&mut phone_end);
    assert_eq!(m.msg_type, DASH_MSG_PAIRING);
    assert_eq!(field(&m, "SPS0="), O5_POD_SPS0_VALUE.as_slice());

    send_raw(&mut phone_end, &O5_MSG_SPS1);
    let m = recv_msg(&mut phone_end);
    let v = field(&m, "SPS1=");
    assert_eq!(v.len(), 80);
    assert_eq!(&v[..64], O5_POD_PUB.as_slice());
    assert_eq!(&v[64..80], O5_POD_NONCE.as_slice());

    send_raw(&mut phone_end, &O5_MSG_SPS21);
    let m = recv_msg(&mut phone_end);
    let v = field(&m, "SPS2.1=");
    let mut pt = vec![0u8; v.len()];
    let n = ccm_decrypt(&O5_CONF, &O5_SPS_NONCE_R0, &[], v, &mut pt).unwrap();
    check_certificate(&pt[..n], &identity);

    send_raw(&mut phone_end, &O5_MSG_SPS2);
    let m = recv_msg(&mut phone_end);
    let v = field(&m, "SPS2=");
    let mut pt = vec![0u8; v.len()];
    let n = ccm_decrypt(&O5_CONF, &O5_SPS_NONCE_R1, &[], v, &mut pt).unwrap();
    let cert_len = n - 64;
    check_certificate(&pt[..cert_len], &identity);
    let sig: [u8; 64] = pt[cert_len..cert_len + 64].try_into().unwrap();
    assert!(p256_verify(&identity, &O5_POD_TRANSCRIPT, &sig));

    send_raw(&mut phone_end, &O5_MSG_SP0GP0);
    let m = recv_msg(&mut phone_end);
    assert_eq!(field(&m, "P0="), &[0xa5]);

    // EAP-AKA
    let pdm_id = [0x17, 0x00, 0x2c, 0x00];
    let pod_id = [0x00, 0x00, 0x10, 0x25];
    let mut msg_seq = 20u8;
    let eap = DashMsg::unmarshal(&G_EAP_REQ_RAW).unwrap();
    let mut m = DashMsg::new(DASH_MSG_SESSION, pdm_id, pod_id);
    m.payload = eap.payload.clone();
    msg_seq += 1;
    m.seq = msg_seq;
    let mut buf = vec![0u8; 4096];
    let n = m.marshal(&mut buf).unwrap();
    send_raw(&mut phone_end, &buf[..n]);
    let rsp = recv_msg(&mut phone_end);
    assert_eq!(rsp.msg_type, DASH_MSG_SESSION);

    let rand: [u8; 16] = eap.payload[12..28].try_into().unwrap();
    let mil = milenage(&O5_LTK, &DASH_EAP_OP, &rand);
    assert_eq!(&rsp.payload[12..20], mil.res.as_slice());
    let ck = mil.ck;
    let mut prefix = [0u8; 8];
    prefix[..4].copy_from_slice(&eap.payload[eap.payload.len() - 4..]);
    prefix[4..8].copy_from_slice(&rsp.payload[24..28]);

    let mut succ = DashMsg::new(DASH_MSG_SESSION, pdm_id, pod_id);
    succ.payload = vec![3, eap.payload[1], 0, 4];
    msg_seq += 1;
    succ.seq = msg_seq;
    let n = succ.marshal(&mut buf).unwrap();
    send_raw(&mut phone_end, &buf[..n]);

    assert!(pod_end.wait_for(|s| s.saved.paired && s.saved.has_session));
    {
        let st = pod_end.state.lock().unwrap();
        assert_eq!(st.saved.ltk, O5_LTK);
        assert!(st.adv_has_pdm_id && st.adv_pdm_id == pdm_id);
    }
    let le = dash_o5_advertised_uuid(Some(&pdm_id));
    assert!(le[15] == 0xce && le[4] == 0x17 && le[1] == 0x00 && le[0] == 0x00);

    let mut nonce_seq = 1u64;
    let mut cmd_seq = 0u8;

    let exchange = |pl: &[u8],
                    signed: bool,
                    phone_end: &mut HostEnd,
                    msg_seq: &mut u8,
                    nonce_seq: &mut u64|
     -> Vec<u8> {
        let mut m = DashMsg::new(
            if signed {
                DASH_MSG_ENCRYPTED_SIGNED
            } else {
                DASH_MSG_ENCRYPTED
            },
            pdm_id,
            pod_id,
        );
        m.payload = pl.to_vec();
        *msg_seq = msg_seq.wrapping_add(1);
        m.seq = *msg_seq;
        m.eqos = 1;
        let mut buf = vec![0u8; 4096];
        let mut rn = m.marshal(&mut buf).unwrap();
        // OmnipodKit does not carry flags from byte 2 into byte 3.
        buf[3] = m.msg_type;
        let nonce = dash_nonce(&prefix, *nonce_seq, true);
        *nonce_seq += 1;
        let pt = buf[16..rn].to_vec();
        let (hdr, rest) = buf.split_at_mut(16);
        ccm_encrypt(&ck, &nonce, hdr, &pt, &mut rest[..rn - 16 + 8]);
        rn += 8;
        if signed {
            buf[rn..rn + 64].fill(0xee);
            rn += 64;
        }
        assert_eq!(
            dash_link_write_raw(true, phone_end, &mut noop_conn, &buf[..rn]),
            DashLinkStatus::Ok
        );

        let rsp = recv_msg(phone_end);
        assert!(
            rsp.msg_type == DASH_MSG_ENCRYPTED && rsp.ack && rsp.ack_num == msg_seq.wrapping_add(1)
        );
        let nonce = dash_nonce(&prefix, *nonce_seq, false);
        *nonce_seq += 1;
        let mut ans = vec![0u8; rsp.payload.len()];
        let an = ccm_decrypt(&ck, &nonce, &rsp.header, &rsp.payload, &mut ans).unwrap();
        ans.truncate(an);

        let mut ack = DashMsg::new(DASH_MSG_ENCRYPTED, pdm_id, pod_id);
        *msg_seq = msg_seq.wrapping_add(1);
        ack.seq = *msg_seq;
        ack.ack = true;
        let rn = ack.marshal(&mut buf).unwrap();
        let nonce = dash_nonce(&prefix, *nonce_seq, true);
        *nonce_seq += 1;
        let (hdr, rest) = buf.split_at_mut(16);
        ccm_encrypt(&ck, &nonce, hdr, &[], &mut rest[..rn - 16 + 8]);
        assert_eq!(
            dash_link_write_raw(true, phone_end, &mut noop_conn, &buf[..rn + 8]),
            DashLinkStatus::Ok
        );
        thread::sleep(Duration::from_millis(20));
        ans
    };

    let command = |cmd: &[u8],
                   signed: bool,
                   phone_end: &mut HostEnd,
                   msg_seq: &mut u8,
                   nonce_seq: &mut u64,
                   cmd_seq: &mut u8|
     -> Vec<u8> {
        let il = 4 + 2 + cmd.len() + 2;
        let mut pl = Vec::with_capacity(12 + il);
        pl.extend_from_slice(b"S0.0=");
        pl.extend_from_slice(&(il as u16).to_be_bytes());
        pl.extend_from_slice(&pod_id);
        let lsf = (u16::from(*cmd_seq & 0x0f) << 10) | (cmd.len() as u16);
        pl.extend_from_slice(&lsf.to_be_bytes());
        pl.extend_from_slice(cmd);
        let crc = crc16_omnipod(&pl[7..13 + cmd.len()]);
        pl.extend_from_slice(&crc.to_be_bytes());
        pl.extend_from_slice(b",G0.0");

        let ans = exchange(&pl, signed, phone_end, msg_seq, nonce_seq);
        *cmd_seq = cmd_seq.wrapping_add(2) & 0x0f;
        assert!(ans.len() >= 16 && &ans[..4] == b"0.0=");
        let inner = usize::from(u16::from_be_bytes([ans[4], ans[5]]));
        let msg = &ans[6..];
        assert_eq!(inner, ans.len() - 6);
        let got = u16::from_be_bytes([msg[inner - 2], msg[inner - 1]]);
        assert_eq!(crc16_omnipod(&msg[..inner - 2]), got);
        assert_eq!((msg[4] >> 2) & 0x0f, cmd_seq.wrapping_sub(1) & 0x0f);
        msg[6..inner - 2].to_vec()
    };

    // GET_VERSION
    let body = command(
        &[0x07, 0x04, 0x00, 0x00, 0x10, 0x25],
        false,
        &mut phone_end,
        &mut msg_seq,
        &mut nonce_seq,
        &mut cmd_seq,
    );
    assert!(body.len() == 0x17 && body[0] == 0x01 && body[8] == 0x05);

    // AID setup commands
    let ans = exchange(
        &O5_AID_UTC,
        false,
        &mut phone_end,
        &mut msg_seq,
        &mut nonce_seq,
    );
    assert!(
        ans.len() == O5_AID_UTC_PREFIX.len() + 1 && ans.starts_with(O5_AID_UTC_PREFIX.as_bytes())
    );
    let ans = exchange(
        &O5_AID_TARGET,
        false,
        &mut phone_end,
        &mut msg_seq,
        &mut nonce_seq,
    );
    assert!(
        ans.len() == O5_AID_TARGET_PREFIX.len() + 194
            && ans.starts_with(&O5_AID_TARGET_PREFIX.as_bytes()[..4])
    );
    let ans = exchange(
        &O5_AID_STATUS,
        false,
        &mut phone_end,
        &mut msg_seq,
        &mut nonce_seq,
    );
    assert_eq!(ans.as_slice(), b"3.11=0");

    // Setup + signed Type 4 command
    let body = command(
        &[0x03, 0x13, 0x00, 0x00, 0x10, 0x25, 0, 0, 0, 0],
        false,
        &mut phone_end,
        &mut msg_seq,
        &mut nonce_seq,
        &mut cmd_seq,
    );
    assert!(body.len() == 0x1d && body[15] == 0x05);
    let body = command(
        &[0x1f, 0x05, 0x49, 0x4e, 0x53, 0x2e, 0x07],
        true,
        &mut phone_end,
        &mut msg_seq,
        &mut nonce_seq,
        &mut cmd_seq,
    );
    assert!(body.len() == 10 && body[0] == 0x1d);
    assert!(!lock.with_state(|s| s.st.basal_active));

    // Switch back to DASH via panel
    assert!(dash_pod_panel_command(
        &lock,
        &mut pod_end,
        "{\"command\":\"setPodType\",\"value\":0}"
    )
    .is_ok());
    lock.with_state(|s| {
        assert_eq!(s.st.pod_type, DashPodType::Dash as u8);
        assert!(!s.st.paired);
    });
    assert_eq!(
        pod_end.state.lock().unwrap().adv_type,
        DashPodType::Dash as u8
    );

    pod_end.push(DashEvType::Stop, &[]);
    handle.join().unwrap();
}
