//! Host tests for the Medtrum patch core, ported verbatim from `test_medtrum.c`.
//! Byte vectors originate from MedtrumKit's own tests (`MedtrumKitTests/`).
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_medtrum::*;

fn expect_single(cmd_id: u8, content: &[u8], want: &[u8]) {
    let mut frags = [Frag::default(); FRAGS_MAX];
    let n = encode_request(cmd_id, 0, content, &mut frags).unwrap();
    assert_eq!(n, 1);
    assert_eq!(frags[0].as_slice(), want);
}

#[test]
fn test_crc8() {
    let auth = [
        0x0e, 0x05, 0x00, 0x00, 0x02, 0x9b, 0x02, 0x00, 0x00, 0x48, 0xcd, 0x12, 0x08,
    ];
    assert_eq!(crc8(&auth), 0x24);

    let sync = [0x05, 0x03, 0x00, 0x00];
    assert_eq!(crc8(&sync), 0xfc);

    let sub = [0x07, 0x04, 0x00, 0x00, 0xff, 0x0f];
    assert_eq!(crc8(&sub), 0xa3);

    let empty = [0x05, 0x10, 0x00, 0x00];
    assert_eq!(crc8(&empty), 0xa4);

    assert_eq!(crc8(&[]), 0);
}

#[test]
fn test_crypto() {
    let sn = [217, 249, 118, 170];
    assert_eq!(gen_key(sn), [235, 57, 134, 200]);

    let sn_word = 2_859_923_929u32;
    assert_eq!(simple_decrypt(sn_word).to_le_bytes(), [33, 191, 130, 7]);
    assert_eq!(simple_decrypt(simple_crypt(sn_word)), sn_word);
    assert_eq!(simple_crypt(simple_decrypt(sn_word)), sn_word);

    assert_eq!(random_gen(0), 0);
    assert_eq!(random_gen(1), 16_807);
}

#[test]
fn test_encode_single() {
    let rev_sn = [0xaa, 0x76, 0xf9, 0xd9];
    let key = gen_key(rev_sn);
    assert_eq!(key, [0x48, 0xcd, 0x12, 0x08]);
    let auth = [0x02, 0x9b, 0x02, 0x00, 0x00, key[0], key[1], key[2], key[3]];
    expect_single(
        cmd::AUTH_REQ,
        &auth,
        &[
            0x0e, 0x05, 0x00, 0x00, 0x02, 0x9b, 0x02, 0x00, 0x00, 0x48, 0xcd, 0x12, 0x08, 0x24,
            0x00,
        ],
    );

    expect_single(cmd::SYNCHRONIZE, &[], &[0x05, 0x03, 0x00, 0x00, 0xfc, 0x00]);
    expect_single(
        cmd::SUBSCRIBE,
        &[0xff, 0x0f],
        &[0x07, 0x04, 0x00, 0x00, 0xff, 0x0f, 0xa3, 0x00],
    );
    expect_single(cmd::GET_TIME, &[], &[0x05, 0x0b, 0x00, 0x00, 0xa1, 0x00]);
    expect_single(
        cmd::SET_TIME,
        &[0x02, 0x28, 0x33, 0x0d, 0x15],
        &[
            0x0a, 0x0a, 0x00, 0x00, 0x02, 0x28, 0x33, 0x0d, 0x15, 0x1a, 0x00,
        ],
    );
    expect_single(
        cmd::SET_TIME_ZONE,
        &[0x3c, 0x00, 0x28, 0x33, 0x0d, 0x15],
        &[
            0x0b, 0x0c, 0x00, 0x00, 0x3c, 0x00, 0x28, 0x33, 0x0d, 0x15, 0x6e, 0x00,
        ],
    );
    expect_single(
        cmd::SET_TIME_ZONE,
        &[0x6c, 0xfd, 0x28, 0x33, 0x0d, 0x15],
        &[
            0x0b, 0x0c, 0x00, 0x00, 0x6c, 0xfd, 0x28, 0x33, 0x0d, 0x15, 0x78, 0x00,
        ],
    );
    expect_single(cmd::PRIME, &[], &[0x05, 0x10, 0x00, 0x00, 0xa4, 0x00]);
    expect_single(
        cmd::SET_BOLUS,
        &[0x01, 0x1c, 0x00, 0x00],
        &[0x09, 0x13, 0x00, 0x00, 0x01, 0x1c, 0x00, 0x00, 0xfd, 0x00],
    );
    expect_single(
        cmd::CANCEL_BOLUS,
        &[0x01],
        &[0x06, 0x14, 0x00, 0x00, 0x01, 0x10, 0x00],
    );
    expect_single(
        cmd::SET_BASAL_PROFILE,
        &[
            0x01, 0x03, 0x10, 0x0e, 0x00, 0x00, 0x01, 0x02, 0x0c, 0x0c, 0x0c,
        ],
        &[
            0x10, 0x15, 0x00, 0x00, 0x01, 0x03, 0x10, 0x0e, 0x00, 0x00, 0x01, 0x02, 0x0c, 0x0c,
            0x0c, 0x43, 0x00,
        ],
    );
    expect_single(
        cmd::SET_TEMP_BASAL,
        &[0x06, 0x19, 0x00, 0x3c, 0x00],
        &[
            0x0a, 0x18, 0x00, 0x00, 0x06, 0x19, 0x00, 0x3c, 0x00, 0x3b, 0x00,
        ],
    );
    expect_single(
        cmd::CANCEL_TEMP_BASAL,
        &[],
        &[0x05, 0x19, 0x00, 0x00, 0xa7, 0x00],
    );
    expect_single(cmd::RESUME_PUMP, &[], &[0x05, 0x1d, 0x00, 0x00, 0x44, 0x00]);
    expect_single(cmd::STOP_PATCH, &[], &[0x05, 0x1f, 0x00, 0x00, 0xf8, 0x00]);
    expect_single(
        cmd::SET_PATCH,
        &[
            0x01, 0x20, 0x03, 0x10, 0x0e, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x1e,
        ],
        &[
            0x10, 0x23, 0x00, 0x00, 0x01, 0x20, 0x03, 0x10, 0x0e, 0x00, 0x00, 0x0c, 0x00, 0x00,
            0x1e, 0x2e, 0x00,
        ],
    );
}

#[test]
fn test_encode_fragmented() {
    let mut frags = [Frag::default(); FRAGS_MAX];

    let c2 = [
        0, 12, 1, 6, 0, 0, 30, 32, 3, 16, 14, 0, 0, 1, 3, 16, 14, 0, 0, 1, 2, 12, 12, 12,
    ];
    let w1 = [
        29, 18, 0, 1, 0, 12, 1, 6, 0, 0, 30, 32, 3, 16, 14, 0, 0, 1, 3, 150,
    ];
    let w2 = [29, 18, 0, 2, 16, 14, 0, 0, 1, 2, 12, 12, 12, 217, 9];
    let n = encode_request(cmd::ACTIVATE, 0, &c2, &mut frags).unwrap();
    assert_eq!(n, 2);
    assert_eq!(frags[0].as_slice(), &w1);
    assert_eq!(frags[1].as_slice(), &w2);

    let c3 = [
        0, 12, 0, 3, 0, 0, 30, 32, 3, 16, 14, 0, 0, 1, 7, 0, 160, 2, 240, 96, 2, 104, 33, 2, 224,
        225, 1, 192, 3, 2, 236, 36, 2, 100, 133, 2,
    ];
    let v1 = [
        41, 18, 0, 1, 0, 12, 0, 3, 0, 0, 30, 32, 3, 16, 14, 0, 0, 1, 7, 173,
    ];
    let v2 = [
        41, 18, 0, 2, 0, 160, 2, 240, 96, 2, 104, 33, 2, 224, 225, 1, 192, 3, 2, 253,
    ];
    let v3 = [41, 18, 0, 3, 236, 36, 2, 100, 133, 2, 144, 163];
    let n = encode_request(cmd::ACTIVATE, 0, &c3, &mut frags).unwrap();
    assert_eq!(n, 3);
    assert_eq!(frags[0].as_slice(), &v1);
    assert_eq!(frags[1].as_slice(), &v2);
    assert_eq!(frags[2].as_slice(), &v3);

    assert_eq!(encode_request(cmd::ACTIVATE, 0, &c3, &mut frags[..2]), None);
    let big = [0u8; CONTENT_MAX + 1];
    assert_eq!(encode_request(cmd::ACTIVATE, 0, &big, &mut frags), None);
}

#[test]
fn test_decode_single_and_fragmented() {
    let auth = [11, 5, 0, 0, 0, 0, 0, 80, 12, 1, 3, 96];
    let mut p = PacketDecoder::new(cmd::AUTH_REQ);
    p.decode(&auth);
    assert!(!p.failed && p.is_complete() && p.has_enough(10));
    assert_eq!(p.data_size, 11);
    assert_eq!(p.sequence, 0);
    assert_eq!(p.response_code, response::OK);
    assert_eq!(p.len, 11);
    assert_eq!(p.data[7], 80);
    assert_eq!(&p.data[8..11], &[12, 1, 3]);

    let gt = [10, 11, 0, 0, 0, 0, 224, 238, 88, 17, 137];
    let mut p = PacketDecoder::new(cmd::GET_TIME);
    p.decode(&gt);
    assert!(!p.failed && p.is_complete() && p.has_enough(10));
    assert_eq!(
        u32::from_le_bytes(p.data[6..10].try_into().unwrap()),
        291_040_992
    );

    let basal = [
        17, 21, 16, 0, 0, 0, 1, 22, 0, 3, 0, 146, 0, 224, 238, 88, 17, 44,
    ];
    let mut p = PacketDecoder::new(cmd::SET_BASAL_PROFILE);
    p.decode(&basal);
    assert!(!p.failed && p.is_complete() && p.has_enough(17));
    assert_eq!(p.sequence, 0);
    assert_eq!(p.response_code, response::OK);
    assert_eq!(p.data[6], 1);
    assert_eq!(u16::from_le_bytes([p.data[7], p.data[8]]), 22);
    assert_eq!(u16::from_le_bytes([p.data[9], p.data[10]]), 3);
    assert_eq!(u16::from_le_bytes([p.data[11], p.data[12]]), 146);

    let act = [
        26, 18, 19, 1, 0, 0, 41, 0, 0, 0, 152, 91, 28, 17, 1, 30, 0, 1, 0, 41, 0, 224, 238, 88, 17,
        184, 0,
    ];
    let mut p = PacketDecoder::new(cmd::ACTIVATE);
    p.decode(&act);
    assert!(!p.failed && p.is_complete() && p.has_enough(25));
    assert_eq!(p.sequence, 1);
    assert_eq!(&p.data[6..10], &[41, 0, 0, 0]);

    let mut skip = [11, 5, 0, 0, 0x00, 0x40, 0, 80, 12, 1, 3, 0];
    skip[11] = crc8(&skip[..11]);
    let mut p = PacketDecoder::new(cmd::AUTH_REQ);
    p.decode(&skip);
    assert!(!p.failed);
    assert_eq!(p.response_code, response::SKIP);

    let s1 = [
        23, 3, 4, 1, 0, 0, 2, 160, 5, 59, 15, 132, 59, 90, 1, 0, 50, 0, 110, 48,
    ];
    let s2 = [23, 3, 4, 2, 6, 0, 0, 182, 224];
    let mut p = PacketDecoder::new(cmd::SYNCHRONIZE);
    p.decode(&s1);
    assert!(!p.failed && p.started && !p.is_complete());
    p.decode(&s2);
    assert!(!p.failed && p.is_complete() && p.has_enough(9));
    assert_eq!(p.sequence, 2);
    assert_eq!(p.len, 23);
    assert_eq!(p.data[6], PatchState::FILLED);
}

#[test]
fn test_decode_failures_and_round_trip() {
    let short_auth = [11, 5, 0, 0, 0, 0, 0, 80, 12, 1, 3];
    let mut p = PacketDecoder::new(cmd::AUTH_REQ);
    p.decode(&short_auth);
    assert!(p.failed);

    let tiny = [11, 5, 0, 0, 0, 0];
    let mut p = PacketDecoder::new(cmd::AUTH_REQ);
    p.decode(&tiny);
    assert!(p.failed);

    let auth = [11, 5, 0, 0, 0, 0, 0, 80, 12, 1, 3, 96];
    let mut p = PacketDecoder::new(cmd::SYNCHRONIZE);
    p.decode(&auth);
    assert!(p.failed);

    let s1 = [
        23, 3, 4, 1, 0, 0, 2, 160, 5, 59, 15, 132, 59, 90, 1, 0, 50, 0, 110, 48,
    ];
    let mut bad2 = [23, 3, 4, 3, 6, 0, 0, 182, 0];
    bad2[8] = crc8(&bad2[..8]);
    let mut p = PacketDecoder::new(cmd::SYNCHRONIZE);
    p.decode(&s1);
    p.decode(&bad2);
    assert!(p.failed);

    let content = [
        0, 12, 0, 3, 0, 0, 30, 32, 3, 16, 14, 0, 0, 1, 7, 0, 160, 2, 240, 96, 2, 104, 33, 2, 224,
        225, 1, 192, 3, 2, 236, 36, 2, 100, 133, 2,
    ];
    let mut frags = [Frag::default(); FRAGS_MAX];
    let n = encode_request(cmd::ACTIVATE, 7, &content, &mut frags).unwrap();
    assert_eq!(n, 3);

    let mut p = PacketDecoder::new(cmd::ACTIVATE);
    for f in &frags[..n] {
        p.decode(f.as_slice());
    }
    assert!(!p.failed && p.is_complete());
    assert_eq!(p.len, content.len() + 5);
    assert_eq!(p.data[0], (content.len() + 5) as u8);
    assert_eq!(p.data[1], cmd::ACTIVATE);
    assert_eq!(p.data[2], 7);
    assert_eq!(&p.data[4..4 + content.len()], &content);
}

#[test]
fn test_io_random() {
    struct FakeRng;
    impl RandomSource for FakeRng {
        fn fill_bytes(&mut self, out: &mut [u8]) {
            out.fill(0xaa);
        }
    }
    let mut rng = FakeRng;
    assert_eq!(gen_session_token(Some(&mut rng)), [0xaa; 4]);
    assert_eq!(gen_session_token(None), [0; 4]);
}

#[test]
fn test_status_payload_and_states() {
    let basal_want = [
        32, 40, 64, 6, 25, 0, 14, 0, 84, 163, 173, 17, 17, 64, 0, 152, 14, 0, 16,
    ];
    let storage_want = [32, 0, 17, 167, 0, 14, 0, 0, 0, 0, 0, 0];
    let bolus_want = [32, 34, 16, 0, 3, 0, 198, 12, 0, 0, 0, 0, 0];

    let mut out = [0u8; STATUS_MAX];

    let mut st = Status {
        state: PatchState::ACTIVE,
        mask: mask::BASAL | mask::RESERVOIR | mask::UNUSED_AUTO_STATUS,
        basal_type: 6,
        basal_sequence: 25,
        basal_patch_id: 14,
        basal_start_time: 296_592_212,
        basal_rate: 17,
        basal_delivery: 4,
        reservoir: 3736,
        ..Status::default()
    };
    st.unused_auto_status[1] = 16;
    let n = st.encode_payload(&mut out);
    assert_eq!(&out[..n], &basal_want);

    let st = Status {
        state: PatchState::ACTIVE,
        mask: mask::STORAGE | mask::UNUSED_CGM,
        storage_sequence: 167,
        storage_patch_id: 14,
        ..Status::default()
    };
    let n = st.encode_payload(&mut out);
    assert_eq!(&out[..n], &storage_want);

    let st = Status {
        state: PatchState::ACTIVE,
        mask: mask::NORMAL_BOLUS | mask::RESERVOIR | mask::UNUSED_CGM,
        bolus_delivered: 3,
        reservoir: 3270,
        ..Status::default()
    };
    let n = st.encode_payload(&mut out);
    assert_eq!(&out[..n], &bolus_want);

    let st = Status {
        state: PatchState::RESERVOIR_EMPTY,
        ..Status::default()
    };
    let n = st.encode_payload(&mut out);
    assert_eq!(&out[..n], &[98, 0, 0]);
    assert_eq!(st.encode_payload(&mut out[..2]), 0);

    assert!(PatchState::is_setup(PatchState::IDLE));
    assert!(PatchState::is_setup(PatchState::FILLED));
    assert!(PatchState::is_setup(PatchState::PRIMING));
    assert!(PatchState::is_setup(PatchState::PRIMED));
    assert!(!PatchState::is_setup(PatchState::ACTIVE));
    assert!(PatchState::is_running(PatchState::ACTIVE));
    assert!(PatchState::is_running(PatchState::SUSPENDED));
    assert!(!PatchState::is_running(PatchState::FILLED));
    assert!(PatchState::is_suspended(PatchState::SUSPENDED));
    assert!(PatchState::is_suspended(PatchState::AUTO_SUSPENDED));
    assert!(!PatchState::is_suspended(PatchState::ACTIVE));
    assert!(PatchState::is_fault(PatchState::OCCLUSION));
    assert!(PatchState::is_fault(PatchState::PATCH_FAULT));
    assert!(PatchState::is_fault(PatchState::RESERVOIR_EMPTY));
    assert!(PatchState::is_terminated(PatchState::STOPPED));
    assert!(PatchState::is_delivery_halted(PatchState::SUSPENDED));
    assert!(PatchState::is_delivery_halted(PatchState::RESERVOIR_EMPTY));
    assert!(!PatchState::is_delivery_halted(PatchState::ACTIVE));
    assert!(PatchState::before_priming(PatchState::FILLED));
    assert!(!PatchState::before_priming(PatchState::PRIMED));
    assert!(PatchState::completed_priming(PatchState::PRIMED));
}

fn patch_filled() -> MedtrumPatch {
    let mut p = MedtrumPatch::new([0; 4]);
    p.authenticated = true;
    p.status.state = PatchState::FILLED;
    p.status.mask = mask::RESERVOIR | mask::BATTERY | mask::STORAGE | mask::AGE;
    p.status.reservoir = 3899;
    p.status.battery = 5_913_476;
    p.status.storage_sequence = 1;
    p.status.storage_patch_id = 50;
    p.status.patch_age = 1646;
    p.sync_tail = 182;
    p
}

fn check_payload(frags: &[Frag], command: u8, rc: u16, want: &[u8]) {
    let mut pkt = PacketDecoder::new(command);
    for f in frags {
        pkt.decode(f.as_slice());
    }
    assert!(!pkt.failed);
    assert!(pkt.is_complete());
    assert_eq!(pkt.response_code, rc);
    assert!(pkt.len >= 6);
    assert_eq!(&pkt.data[6..pkt.len], want);
}

#[test]
fn test_sync_vectors_and_get_record() {
    let f1 = [
        23, 3, 4, 1, 0, 0, 2, 160, 5, 59, 15, 132, 59, 90, 1, 0, 50, 0, 110, 48,
    ];
    let f2 = [23, 3, 4, 2, 6, 0, 0, 182, 224];
    let mut p = patch_filled();
    let mut resp = [Frag::default(); FRAGS_MAX];
    let n = p.handle(cmd::SYNCHRONIZE, 4, &[], &mut resp).unwrap();
    assert_eq!(n, 2);
    assert_eq!(resp[0].as_slice(), &f1);
    assert_eq!(resp[1].as_slice(), &f2);

    let full1 = [
        47, 3, 3, 1, 0, 0, 32, 238, 13, 128, 5, 0, 128, 0, 0, 6, 25, 0, 14, 150,
    ];
    let full2 = [
        47, 3, 3, 2, 0, 84, 163, 173, 17, 17, 64, 0, 152, 14, 248, 137, 173, 17, 240, 202,
    ];
    let full3 = [
        47, 3, 3, 3, 11, 90, 26, 0, 14, 0, 187, 31, 0, 0, 140, 14, 200, 238,
    ];
    let total = [
        47, 3, 3, 1, 0, 0, 32, 238, 13, 128, 5, 0, 128, 0, 0, 6, 25, 0, 14, 0, 84, 163, 173, 17,
        17, 64, 0, 152, 14, 248, 137, 173, 17, 240, 11, 90, 26, 0, 14, 0, 187, 31, 0, 0, 140, 14,
        200,
    ];
    let mut p = MedtrumPatch::new([0; 4]);
    p.authenticated = true;
    p.status.state = PatchState::ACTIVE;
    p.status.mask = mask::NORMAL_BOLUS
        | mask::EXTENDED_BOLUS
        | mask::BASAL
        | mask::RESERVOIR
        | mask::START_TIME
        | mask::BATTERY
        | mask::STORAGE
        | mask::AGE
        | mask::MAGNETO_PLACE;
    p.status.bolus_completed = true;
    p.status.bolus_delivered = 5;
    p.status.extended_bolus[0] = 128;
    p.status.basal_type = 6;
    p.status.basal_sequence = 25;
    p.status.basal_patch_id = 14;
    p.status.basal_start_time = 296_592_212;
    p.status.basal_rate = 17;
    p.status.basal_delivery = 4;
    p.status.reservoir = 3736;
    p.status.start_time = 296_585_720;
    p.status.battery = 5_901_296;
    p.status.storage_sequence = 26;
    p.status.storage_patch_id = 14;
    p.status.patch_age = 8123;
    p.status.magneto_placement = 3724;
    p.sync_tail = 200;

    let n = p.handle(cmd::SYNCHRONIZE, 3, &[], &mut resp).unwrap();
    assert_eq!(n, 3);
    assert_eq!(resp[0].as_slice(), &full1);
    assert_eq!(resp[1].as_slice(), &full2);
    assert_eq!(resp[2].as_slice(), &full3);

    let mut pkt = PacketDecoder::new(cmd::SYNCHRONIZE);
    for f in &resp[..n] {
        pkt.decode(f.as_slice());
    }
    assert!(!pkt.failed && pkt.is_complete());
    assert_eq!(&pkt.data[..pkt.len], &total);

    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.authenticated = true;
    p.status.state = PatchState::ACTIVE;
    p.status.storage_sequence = 7;
    p.status.storage_patch_id = 0x1234;
    p.delivery.patch_id[0] = 0x34;
    p.delivery.patch_id[1] = 0x12;
    p.delivery.patch_time = 0x1122_3344;
    p.delivery.timezone_minutes = 60;
    let n = p
        .handle(cmd::GET_RECORD, 9, &[3, 0, 0x34, 0x12], &mut resp)
        .unwrap();
    let mut pkt = PacketDecoder::new(cmd::GET_RECORD);
    for f in &resp[..n] {
        pkt.decode(f.as_slice());
    }
    assert!(!pkt.failed && pkt.is_complete());
    assert_eq!(pkt.response_code, response::NO_RECORD);
    assert_eq!(pkt.len, 6);
}

#[test]
fn test_session_and_failures() {
    let auth_want = [11, 5, 0, 0, 0, 0, 2, 80, 12, 1, 3, 49];
    let sync1_want = [
        23, 3, 1, 1, 0, 0, 2, 160, 5, 59, 15, 132, 59, 90, 1, 0, 50, 0, 110, 132,
    ];
    let sync2_want = [23, 3, 1, 2, 6, 0, 0, 182, 223];
    let sub_want = [7, 4, 2, 0, 0, 0, 2, 177];

    let sn = [217, 249, 118, 170];
    let mut p = patch_filled();
    p.sn = sn;
    p.device_type = 80;
    p.sw_version = [12, 1, 3];

    let key = gen_key([sn[3], sn[2], sn[1], sn[0]]);
    let content = [2, 155, 2, 0, 0, key[0], key[1], key[2], key[3]];
    let mut resp = [Frag::default(); FRAGS_MAX];

    let n = p.handle(cmd::AUTH_REQ, 0, &content, &mut resp).unwrap();
    assert_eq!(n, 1);
    assert!(p.authenticated);
    assert_eq!(p.session_token, [155, 2, 0, 0]);
    assert_eq!(resp[0].as_slice(), &auth_want);

    let n = p.handle(cmd::SYNCHRONIZE, 1, &[], &mut resp).unwrap();
    assert_eq!(n, 2);
    assert_eq!(resp[0].as_slice(), &sync1_want);
    assert_eq!(resp[1].as_slice(), &sync2_want);

    let n = p
        .handle(cmd::SUBSCRIBE, 2, &[0xff, 0x0f], &mut resp)
        .unwrap();
    assert_eq!(n, 1);
    assert!(p.subscribed);
    assert_eq!(p.subscribe_mask, 0x0fff);
    assert_eq!(resp[0].as_slice(), &sub_want);

    let mut note = [0u8; STATUS_MAX];
    let note_len = p.notification(&mut note);
    assert_eq!(note_len, 16);
    assert_eq!(note[0], PatchState::FILLED);
    assert_eq!(u16::from_le_bytes([note[1], note[2]]), p.status.mask);

    // Failures
    let mut p = MedtrumPatch::new(sn);
    p.device_type = 80;
    let n = p
        .handle(cmd::AUTH_REQ, 0, &[2, 155, 2, 0, 0, 0, 0, 0, 0], &mut resp)
        .unwrap();
    assert_eq!(n, 1);
    assert!(!p.authenticated);
    let mut pkt = PacketDecoder::new(cmd::AUTH_REQ);
    pkt.decode(resp[0].as_slice());
    assert!(!pkt.failed && pkt.response_code == response::BAD_TOKEN);

    let n = p.handle(cmd::SYNCHRONIZE, 1, &[], &mut resp).unwrap();
    assert_eq!(n, 1);
    let mut pkt = PacketDecoder::new(cmd::SYNCHRONIZE);
    pkt.decode(resp[0].as_slice());
    assert_eq!(pkt.response_code, response::BAD_TOKEN);

    assert_eq!(p.handle(cmd::GET_DEVICE_TYPE, 0, &[], &mut resp), None);
    let big = [0u8; 250];
    assert_eq!(
        encode_response(cmd::SYNCHRONIZE, 0, 0, &big, &mut resp),
        None
    );
}

#[test]
fn test_priming_lifecycle_and_faults() {
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    let mut resp = [Frag::default(); FRAGS_MAX];
    p.set_state(PatchState::FILLED);
    assert_eq!(p.handle(cmd::PRIME, 0, &[], &mut resp), Some(1));
    assert_eq!(p.status.state, PatchState::PRIMING);
    assert_eq!(p.status.prime_progress, 0);

    p.tick(1_000_000);
    assert_eq!(p.status.state, PatchState::PRIMING);
    assert_eq!(p.status.prime_progress, 0);

    p.tick(1_060_000);
    assert_eq!(p.status.prime_progress, PRIME_FULL / 2);
    assert_eq!(p.status.state, PatchState::PRIMING);

    p.tick(1_120_000);
    assert_eq!(p.status.prime_progress, PRIME_FULL);
    assert_eq!(p.status.state, PatchState::PRIMED);
    assert!(PatchState::completed_priming(p.status.state));

    p.tick(1_180_000);
    assert_eq!(p.status.state, PatchState::PRIMED);

    // Full lifecycle
    let prime_pl = [3];
    let activate_pl = [
        41, 0, 0, 0, 128, 81, 1, 0, 1, 20, 0, 1, 0, 41, 0, 128, 81, 1, 0,
    ];
    let note_active = [
        32, 232, 5, 1, 1, 0, 41, 0, 128, 81, 1, 0, 20, 0, 0, 152, 14, 128, 81, 1, 0, 240, 11, 90,
        1, 0, 41, 0, 0, 0, 0, 0,
    ];
    let setbasal_pl = [1, 20, 0, 2, 0, 41, 0, 128, 81, 1, 0];
    let settemp_pl = [6, 25, 0, 3, 0, 41, 0, 128, 81, 1, 0];
    let canceltemp_pl = [1, 20, 0, 4, 0, 41, 0, 0xbc, 0x51, 1, 0];
    let gettime_pl = [188, 81, 1, 0];
    let stop_pl = [12, 0, 41, 0];

    let mut p = MedtrumPatch::new([217, 249, 118, 170]);
    p.device_type = 80;
    p.sw_version = [12, 1, 3];
    p.set_patch_id([41, 0, 0, 0]);
    p.set_reservoir(3736);
    p.set_battery(5_901_296);

    let mut seq = 0u8;
    p.set_state(PatchState::FILLED);
    let n = p
        .handle(cmd::SET_TIME, seq, &[2, 0x80, 0x51, 0x01, 0x00], &mut resp)
        .unwrap();
    seq += 1;
    assert_eq!(n, 1);
    assert_eq!(p.delivery.patch_time, 86_400);

    let n = p.handle(cmd::PRIME, seq, &[], &mut resp).unwrap();
    seq += 1;
    check_payload(&resp[..n], cmd::PRIME, response::OK, &prime_pl);

    let activate = [
        0, 12, 1, 6, 0, 0, 30, 32, 3, 16, 14, 0, 0, 1, 1, 0x00, 0x40, 0x01,
    ];
    let n = p.handle(cmd::ACTIVATE, seq, &activate, &mut resp).unwrap();
    seq += 1;
    assert_eq!(n, 2);
    check_payload(&resp[..n], cmd::ACTIVATE, response::OK, &activate_pl);

    let mut note = [0u8; STATUS_MAX];
    let note_len = p.notification(&mut note);
    assert_eq!(&note[..note_len], &note_active);

    let n = p
        .handle(
            cmd::SET_BASAL_PROFILE,
            seq,
            &[1, 1, 0x00, 0x40, 0x01],
            &mut resp,
        )
        .unwrap();
    seq += 1;
    check_payload(
        &resp[..n],
        cmd::SET_BASAL_PROFILE,
        response::OK,
        &setbasal_pl,
    );

    let n = p
        .handle(
            cmd::SET_TEMP_BASAL,
            seq,
            &[6, 0x19, 0x00, 0x3C, 0x00],
            &mut resp,
        )
        .unwrap();
    seq += 1;
    check_payload(&resp[..n], cmd::SET_TEMP_BASAL, response::OK, &settemp_pl);

    let n = p
        .handle(cmd::SET_BOLUS, seq, &[1, 0x1C, 0x00, 0], &mut resp)
        .unwrap();
    seq += 1;
    check_payload(&resp[..n], cmd::SET_BOLUS, response::OK, &[32]);

    p.tick(1_000_000);
    p.tick(1_020_000);
    assert_eq!(p.delivery.patch_time, 86_420);
    assert_eq!(p.status.bolus_delivered, 10);
    p.tick(1_060_000);
    assert_eq!(p.delivery.patch_time, 86_460);
    assert_eq!(p.status.bolus_delivered, 28);
    assert!(p.status.bolus_completed);
    assert!(!p.delivery.bolus_active);
    assert_eq!(p.status.patch_age, 60);

    let n = p
        .handle(cmd::CANCEL_TEMP_BASAL, seq, &[], &mut resp)
        .unwrap();
    seq += 1;
    check_payload(
        &resp[..n],
        cmd::CANCEL_TEMP_BASAL,
        response::OK,
        &canceltemp_pl,
    );

    let n = p.handle(cmd::CANCEL_BOLUS, seq, &[1], &mut resp).unwrap();
    seq += 1;
    assert_eq!(n, 1);
    assert_eq!(p.status.mask & mask::NORMAL_BOLUS, 0);

    let n = p
        .handle(cmd::SUSPEND_PUMP, seq, &[3, 120], &mut resp)
        .unwrap();
    seq += 1;
    check_payload(&resp[..n], cmd::SUSPEND_PUMP, response::OK, &[69]);

    let n = p.handle(cmd::RESUME_PUMP, seq, &[], &mut resp).unwrap();
    seq += 1;
    check_payload(&resp[..n], cmd::RESUME_PUMP, response::OK, &[32]);

    let set_patch = [1, 0x20, 0x03, 0x10, 0x0E, 0, 0, 12, 0, 0, 30];
    let n = p
        .handle(cmd::SET_PATCH, seq, &set_patch, &mut resp)
        .unwrap();
    seq += 1;
    check_payload(&resp[..n], cmd::SET_PATCH, response::OK, &[32]);
    assert_eq!(p.delivery.max_hourly, 800);
    assert_eq!(p.delivery.max_daily, 3600);

    p.set_alarm(ALARM_LOW_BATTERY);
    assert_ne!(p.status.mask & mask::ALARM, 0);
    let n = p.handle(cmd::CLEAR_ALARM, seq, &[4, 0], &mut resp).unwrap();
    seq += 1;
    assert_eq!(n, 1);
    assert_eq!(p.status.mask & mask::ALARM, 0);

    let n = p.handle(cmd::GET_TIME, seq, &[], &mut resp).unwrap();
    seq += 1;
    check_payload(&resp[..n], cmd::GET_TIME, response::OK, &gettime_pl);

    let n = p
        .handle(
            cmd::SET_TIME_ZONE,
            seq,
            &[0x3C, 0x00, 0xA0, 0x86, 0x01, 0x00],
            &mut resp,
        )
        .unwrap();
    seq += 1;
    assert_eq!(n, 1);
    assert_eq!(p.delivery.timezone_minutes, 60);
    assert_eq!(p.delivery.patch_time, 100_000);

    let n = p
        .handle(
            cmd::SET_TIME_ZONE,
            seq,
            &[0xD4, 0xFE, 0xA0, 0x86, 0x01, 0x00],
            &mut resp,
        )
        .unwrap();
    seq += 1;
    assert_eq!(n, 1);
    assert_eq!(p.delivery.timezone_minutes, -300);

    let n = p
        .handle(cmd::SET_TIME, seq, &[2, 0x40, 0x0D, 0x03, 0x00], &mut resp)
        .unwrap();
    seq += 1;
    assert_eq!(n, 1);
    assert_eq!(p.delivery.patch_time, 200_000);

    let n = p.handle(cmd::STOP_PATCH, seq, &[], &mut resp).unwrap();
    check_payload(&resp[..n], cmd::STOP_PATCH, response::OK, &stop_pl);
    assert_eq!(p.status.state, PatchState::STOPPED);
    assert_eq!(p.status.mask, 0);

    // Fault mapping
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_fault(PatchState::OCCLUSION);
    assert!(PatchState::is_fault(p.status.state));
    assert!(PatchState::is_terminated(p.status.state));
    p.set_alarm(ALARM_LOW_BATTERY | ALARM_LOW_RESERVOIR);
    assert_eq!(p.status.alarm_flags, 3);
    p.set_alarm(0);
    assert_eq!(p.status.mask & mask::ALARM, 0);

    let mut q = MedtrumPatch::new([0; 4]);
    let n = q.handle(cmd::PRIME, 0, &[], &mut resp).unwrap();
    let mut pkt = PacketDecoder::new(cmd::PRIME);
    pkt.decode(resp[0].as_slice());
    assert_eq!(n, 1);
    assert_eq!(pkt.response_code, response::BAD_STATE);
}

#[test]
fn test_request_parser() {
    let empty: &[(&[u8], u8)] = &[
        (&[0x05, 0x03, 0x00, 0x00, 0xfc, 0x00], 3),
        (&[0x05, 0x0b, 0x00, 0x00, 0xa1, 0x00], 11),
        (&[0x05, 0x10, 0x00, 0x00, 0xa4, 0x00], 16),
        (&[0x05, 0x1d, 0x00, 0x00, 0x44, 0x00], 29),
        (&[0x05, 0x1f, 0x00, 0x00, 0xf8, 0x00], 31),
        (&[0x05, 0x19, 0x00, 0x00, 0xa7, 0x00], 25),
    ];
    for &(frame, expected_cmd) in empty {
        let mut r = RequestAssembler::new();
        assert!(r.feed(frame));
        assert_eq!(r.command, expected_cmd);
        assert_eq!(r.sequence, 0);
        assert_eq!(r.content_len, 0);
    }

    let auth = [
        0x0e, 0x05, 0x00, 0x00, 0x02, 0x9b, 0x02, 0x00, 0x00, 0x48, 0xcd, 0x12, 0x08, 0x24, 0x00,
    ];
    let mut r = RequestAssembler::new();
    assert!(r.feed(&auth));
    assert_eq!(r.command, 5);
    assert_eq!(r.content(), &auth[4..13]);

    let act1 = [
        29, 18, 0, 1, 0, 12, 1, 6, 0, 0, 30, 32, 3, 16, 14, 0, 0, 1, 3, 150,
    ];
    let act2 = [29, 18, 0, 2, 16, 14, 0, 0, 1, 2, 12, 12, 12, 217, 9];
    let mut r = RequestAssembler::new();
    assert!(!r.feed(&act1));
    assert!(r.feed(&act2));
    assert_eq!(r.command, 18);
    assert_eq!(r.content_len, 24);
    assert_eq!(&r.content()[..15], &act1[4..19]);
    assert_eq!(&r.content()[15..24], &act2[4..13]);

    let a3_1 = [
        41, 18, 0, 1, 0, 12, 0, 3, 0, 0, 30, 32, 3, 16, 14, 0, 0, 1, 7, 173,
    ];
    let a3_2 = [
        41, 18, 0, 2, 0, 160, 2, 240, 96, 2, 104, 33, 2, 224, 225, 1, 192, 3, 2, 253,
    ];
    let a3_3 = [41, 18, 0, 3, 236, 36, 2, 100, 133, 2, 144, 163];
    let mut r = RequestAssembler::new();
    assert!(!r.feed(&a3_1));
    assert!(!r.feed(&a3_2));
    assert!(r.feed(&a3_3));
    assert_eq!(r.command, 18);
    assert_eq!(r.content_len, 36);

    let mut r = RequestAssembler::new();
    assert!(!r.feed(&[0x05, 0x03, 0x00, 0x00, 0xfc, 0x01]));
    let mut r = RequestAssembler::new();
    assert!(!r.feed(&[0x05, 0x03, 0x00, 0x00, 0xfc]));

    let mut r = RequestAssembler::new();
    assert!(!r.feed(&act1));
    let mut wrong_seq = [23, 3, 4, 3, 6, 0, 0, 182, 0];
    wrong_seq[8] = crc8(&wrong_seq[..8]);
    assert!(!r.feed(&wrong_seq));
}
