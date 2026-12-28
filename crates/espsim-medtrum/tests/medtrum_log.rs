//! Host tests for the Medtrum patch record log, ported from `test_medtrum_log.c`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_medtrum::*;

const T0: u32 = 301_989_888;
const PATCH: u16 = 0x1234;
const D: usize = 18;

fn rd16(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}

fn rd32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

struct Rig {
    p: MedtrumPatch,
    clock_ms: i64,
    seq: u8,
}

impl Rig {
    fn activated() -> Self {
        let mut p = MedtrumPatch::new([0x4A, 0x12, 0xD8, 0x28]);
        p.set_patch_id([0x34, 0x12, 0, 0]);
        p.set_reservoir(4000);
        p.set_state(PatchState::FILLED);
        let mut rig = Self {
            p,
            clock_ms: 1_000_000,
            seq: 0,
        };
        rig.p.tick(rig.clock_ms);
        rig.set_time(T0);
        let activate = [
            0, 12, 1, 6, 0, 0, 30, 32, 3, 16, 14, 0, 0, 1, 1, 0x00, 0x40, 0x01,
        ];
        rig.send(cmd::ACTIVATE, &activate);
        rig
    }

    fn send(&mut self, command: u8, content: &[u8]) -> PacketDecoder {
        let mut frags = [Frag::default(); FRAGS_MAX];
        let n = self
            .p
            .handle(command, self.seq, content, &mut frags)
            .unwrap();
        self.seq = self.seq.wrapping_add(1);
        let mut pkt = PacketDecoder::new(command);
        for f in &frags[..n] {
            pkt.decode(f.as_slice());
        }
        assert!(n > 0 && !pkt.failed && pkt.is_complete());
        pkt
    }

    fn read_record(&mut self, index: u16, patch_id: u16) -> PacketDecoder {
        let ib = index.to_le_bytes();
        let pb = patch_id.to_le_bytes();
        self.send(cmd::GET_RECORD, &[ib[0], ib[1], pb[0], pb[1]])
    }

    fn pass(&mut self, seconds: u32) {
        let mut s = 0;
        while s < seconds {
            let step = (seconds - s).min(10);
            self.clock_ms += i64::from(step) * 1000;
            self.p.tick(self.clock_ms);
            s += step;
        }
    }

    fn set_time(&mut self, t: u32) {
        let b = t.to_le_bytes();
        self.send(cmd::SET_TIME, &[2, b[0], b[1], b[2], b[3]]);
    }

    fn set_temp(&mut self, rate: u16, minutes: u16) {
        let r = rate.to_le_bytes();
        let m = minutes.to_le_bytes();
        self.send(cmd::SET_TEMP_BASAL, &[6, r[0], r[1], m[0], m[1]]);
    }

    fn set_bolus(&mut self, pulses: u16) {
        let b = pulses.to_le_bytes();
        self.send(cmd::SET_BOLUS, &[1, b[0], b[1], 0]);
    }
}

fn check_basal(
    pkt: &PacketDecoder,
    basal_type: u8,
    reason: u8,
    start: u32,
    end: u32,
    rate: u16,
    delivered: u16,
) {
    assert_eq!(pkt.response_code, response::OK);
    assert_eq!(pkt.len, 6 + 12 + 16 + 5);
    let d = &pkt.data[D..];
    assert_eq!(pkt.data[8], RecType::BASAL);
    assert_eq!(rd32(&d[0..4]), start);
    assert_eq!(rd32(&d[4..8]), end);
    assert_eq!(d[8], basal_type);
    assert_eq!(d[9], reason);
    assert_eq!(rd16(&d[10..12]), rate);
    assert_eq!(rd16(&d[12..14]), delivered);
}

fn check_bolus(pkt: &PacketDecoder, cause: u8, start: u32, requested: u16, delivered: u16) {
    assert_eq!(pkt.response_code, response::OK);
    assert_eq!(pkt.len, 6 + 12 + 28 + 5);
    let d = &pkt.data[D..];
    assert_eq!(pkt.data[8], RecType::BOLUS);
    assert_eq!(d[0] & 0x0F, 1);
    assert_eq!(d[1], cause);
    assert_eq!(rd32(&d[4..8]), start);
    assert_eq!(rd16(&d[8..10]), requested);
    assert_eq!(rd16(&d[10..12]), delivered);
}

#[test]
fn test_activation() {
    let mut rig = Rig::activated();
    assert_eq!(rig.p.log_newest(), 1);
    assert_eq!(rig.p.status.storage_sequence, 1);
    assert_eq!(rig.p.status.storage_patch_id, PATCH);
    assert_ne!(rig.p.status.mask & mask::STORAGE, 0);

    let r = rig.read_record(1, PATCH);
    assert_eq!(r.response_code, response::OK);
    assert_eq!(r.len, 6 + 12 + 16 + 5);
    assert_eq!(r.data[8], RecType::TIME_SYNC);
    assert!(rd32(&r.data[D..D + 4]) < TIME_SANE_FLOOR);
    assert_eq!(rd32(&r.data[D + 4..D + 8]), T0);
}

#[test]
fn test_temp_cancelled_expires_and_replaced() {
    let mut rig = Rig::activated();
    rig.pass(1800);
    let before_temp = rig.p.status.reservoir;
    assert_eq!(before_temp, 4000 - 10);
    rig.set_temp(40, 60);
    rig.pass(900);
    let lost = before_temp - rig.p.status.reservoir;
    assert_eq!(lost, 10);
    rig.send(cmd::CANCEL_TEMP_BASAL, &[]);
    assert_eq!(rig.p.log_newest(), 3);
    rig.send(cmd::CANCEL_TEMP_BASAL, &[]);
    assert_eq!(rig.p.log_newest(), 3);
    let r = rig.read_record(2, PATCH);
    check_basal(
        &r,
        BASAL_STANDARD,
        EndReason::SUCCESS,
        T0,
        T0 + 1800,
        20,
        10,
    );
    let r = rig.read_record(3, PATCH);
    check_basal(
        &r,
        BASAL_ABSOLUTE_TEMP,
        EndReason::SUCCESS,
        T0 + 1800,
        T0 + 2700,
        40,
        lost,
    );

    let mut rig = Rig::activated();
    rig.set_temp(60, 10);
    rig.pass(595);
    assert_eq!(rig.p.log_newest(), 2);
    rig.pass(60);
    assert_eq!(rig.p.log_newest(), 3);
    let r = rig.read_record(3, PATCH);
    check_basal(
        &r,
        BASAL_ABSOLUTE_TEMP,
        EndReason::SUCCESS,
        T0,
        T0 + 600,
        60,
        10,
    );
    assert!(rig.p.delivery.seg_open && rig.p.delivery.seg_type == BASAL_STANDARD);
    assert_eq!(rig.p.delivery.seg_start, T0 + 600);

    let mut rig = Rig::activated();
    rig.pass(60);
    rig.set_temp(40, 30);
    rig.pass(300);
    rig.set_temp(10, 30);
    assert_eq!(rig.p.log_newest(), 3);
    let r = rig.read_record(3, PATCH);
    assert_eq!(rd32(&r.data[D..D + 4]), T0 + 60);
    assert_eq!(rd32(&r.data[D + 4..D + 8]), T0 + 360);
    assert_eq!(r.data[D + 8], BASAL_ABSOLUTE_TEMP);
    assert_eq!(r.data[D + 9], EndReason::SUCCESS);
    assert_eq!(rd16(&r.data[D + 10..D + 12]), 40);
}

#[test]
fn test_bolus_and_suspend_resume() {
    let mut rig = Rig::activated();
    rig.set_bolus(20);
    assert_eq!(rig.p.log_newest(), 1);
    rig.pass(60);
    assert_eq!(rig.p.log_newest(), 2);
    let r = rig.read_record(2, PATCH);
    check_bolus(&r, BOLUS_CAUSE_DONE, T0, 20, 20);

    rig.set_bolus(40);
    rig.pass(20);
    rig.send(cmd::CANCEL_BOLUS, &[1]);
    assert_eq!(rig.p.log_newest(), 3);
    let r = rig.read_record(3, PATCH);
    check_bolus(&r, BOLUS_CAUSE_STOPPED, T0 + 60, 40, 10);

    let mut rig = Rig::activated();
    rig.pass(600);
    rig.send(cmd::SUSPEND_PUMP, &[3, 30]);
    rig.pass(1800);
    rig.send(cmd::RESUME_PUMP, &[]);
    assert_eq!(rig.p.log_newest(), 4);

    let r = rig.read_record(2, PATCH);
    check_basal(
        &r,
        BASAL_STANDARD,
        EndReason::SUSPEND_MANUAL,
        T0,
        T0 + 600,
        20,
        3,
    );

    let r = rig.read_record(3, PATCH);
    assert_eq!(r.len, 6 + 12 + 16 + 5);
    assert_eq!(r.data[8], RecType::ALARM);
    assert_eq!(rd32(&r.data[D..D + 4]), 600);
    assert_eq!(rd32(&r.data[D + 4..D + 8]), T0 + 600);
    assert_eq!(rd16(&r.data[D + 8..D + 10]), ALARM_CODE_SUSPENDED);
    assert_eq!(rd16(&r.data[D + 10..D + 12]), 0xFFFF);
    assert_eq!(rd16(&r.data[D + 12..D + 14]), 5);
    assert_eq!(rd16(&r.data[D + 14..D + 16]), 34);

    let r = rig.read_record(4, PATCH);
    assert_eq!(r.len, 6 + 12 + 8 + 5);
    assert_eq!(r.data[8], RecType::AUTO3);
    assert_eq!(rd16(&r.data[D..D + 2]), AUTO3_CODE_RESUMED);
    assert_eq!(rd16(&r.data[D + 2..D + 4]), 0xFFFF);
    assert_eq!(rd32(&r.data[D + 4..D + 8]), T0 + 2400);
    assert!(rig.p.delivery.seg_open && rig.p.delivery.seg_start == T0 + 2400);
}

#[test]
fn test_read_is_pure_new_patch_stop_and_layout() {
    let mut rig = Rig::activated();
    rig.set_temp(40, 30);
    let newest = rig.p.log_newest();
    let a = rig.read_record(2, PATCH);
    let b = rig.read_record(2, PATCH);
    assert_eq!(&a.data[6..a.len], &b.data[6..b.len]);
    assert_eq!(rig.p.log_newest(), newest);

    let none = rig.read_record(0, PATCH);
    assert_eq!(none.response_code, response::NO_RECORD);
    assert_eq!(none.len, 6);
    assert_eq!(
        rig.read_record(newest + 1, PATCH).response_code,
        response::NO_RECORD
    );
    assert_eq!(
        rig.read_record(1, 0x4321).response_code,
        response::NO_RECORD
    );

    assert_eq!(rig.p.reads.total, 5);
    let last = rig.p.reads.get(0).unwrap();
    assert_eq!(
        (last.index, last.patch_id, last.response_code, last.rec_type),
        (1, 0x4321, response::NO_RECORD, 0)
    );
    let first = rig.p.reads.get(4).unwrap();
    assert_eq!(
        (first.index, first.response_code, first.rec_type),
        (2, response::OK, RecType::BASAL)
    );
    assert!(rig.p.reads.get(5).is_none());

    // New patch
    rig.send(cmd::STOP_PATCH, &[]);
    assert_eq!(rig.p.log_newest(), 0);
    rig.p.set_patch_id([0x78, 0x56, 0, 0]);
    rig.set_time(T0 + 5000);
    assert_eq!(rig.p.log_newest(), 1);
    let r = rig.read_record(1, 0x5678);
    assert_eq!(r.response_code, response::OK);
    assert_eq!(rd16(&r.data[14..16]), 0x5678);
    assert_eq!(rd16(&r.data[16..18]), 1);
    assert_eq!(rig.read_record(2, PATCH).response_code, response::NO_RECORD);

    // Stop writes bolus + segment before clearing patch id
    let mut rig = Rig::activated();
    rig.pass(100);
    rig.set_bolus(40);
    rig.pass(20);
    let stop = rig.send(cmd::STOP_PATCH, &[]);
    assert_eq!(rd16(&stop.data[6..8]), 3);
    assert_eq!(rig.p.log.count, 3);
    let bolus = rig.p.log.small[1];
    assert_eq!(
        (bolus.rec_type, bolus.b, bolus.v1),
        (RecType::BOLUS, BOLUS_CAUSE_STOPPED, 10)
    );
    let seg = rig.p.log.small[2];
    assert_eq!(
        (seg.rec_type, seg.b, seg.t1),
        (RecType::BASAL, EndReason::STOP, T0 + 120)
    );

    // Layout
    let mut rig = Rig::activated();
    rig.set_bolus(20);
    rig.pass(60);
    let r = rig.read_record(2, PATCH);
    assert_eq!(r.len, 6 + 45);
    let rec = &r.data[6..r.len];
    assert_eq!(rec[0], 0xAA);
    assert_eq!(rec[2], RecType::BOLUS);
    assert_eq!(&rec[4..8], &rig.p.sn);
    assert_eq!(rd16(&rec[8..10]), PATCH);
    assert_eq!(rd16(&rec[10..12]), 2);
    assert_eq!(&rec[24..40], &[0; 16]);
    assert_eq!(&rec[40..45], &[0; 5]);
}

#[test]
fn test_clock_sets_panel_halt_wrap_and_restore() {
    let mut rig = Rig::activated();
    rig.pass(100);
    rig.set_time(T0 + 100 + 3600);
    assert_eq!(rig.p.log_newest(), 2);
    assert_eq!(rig.p.delivery.seg_start, T0 + 3600);
    let cur = rig.p.delivery.patch_time;
    rig.set_time(cur);
    assert_eq!(rig.p.log_newest(), 3);
    let r = rig.read_record(3, PATCH);
    assert_eq!(r.data[8], RecType::TIME_SYNC);
    assert_eq!(rd32(&r.data[D..D + 4]), rd32(&r.data[D + 4..D + 8]));

    let t = (T0 + 9000).to_le_bytes();
    rig.send(cmd::SET_TIME_ZONE, &[0x3C, 0x00, t[0], t[1], t[2], t[3]]);
    assert_eq!(rig.p.log_newest(), 4);
    rig.set_temp(40, 30);
    let r = rig.read_record(5, PATCH);
    assert_eq!(rd32(&r.data[D..D + 4]), T0 + 3600 + (9000 - 3700));
    assert_eq!(rd32(&r.data[D + 4..D + 8]), T0 + 9000);

    // Panel halt
    let mut rig = Rig::activated();
    rig.pass(300);
    rig.p.set_fault(PatchState::OCCLUSION);
    assert_eq!(rig.p.log_newest(), 2);
    assert_eq!(rig.read_record(2, PATCH).data[D + 9], EndReason::OCCLUSION);
    rig.pass(100);
    rig.p.set_fault(PatchState::ACTIVE);
    assert!(rig.p.delivery.seg_open && rig.p.delivery.seg_start == T0 + 400);
    rig.p.set_state(PatchState::HOURLY_MAX_SUSPENDED);
    assert_eq!(rig.read_record(3, PATCH).data[D + 9], EndReason::HOURLY_MAX);
    rig.send(cmd::CLEAR_ALARM, &[ALERT_HOURLY as u8, 0]);
    assert_eq!(rig.p.status.state, PatchState::ACTIVE);
    assert_eq!(rig.p.log_newest(), 3);

    // Wrap (small ring)
    let mut rig = Rig::activated();
    check_wrap(&mut rig, LOG_SMALL as u16);

    // Wrap (attached 1024-record ring)
    let mut rig = Rig::activated();
    rig.p.log.attach_capacity(LOG_CAP);
    rig.set_time(T0);
    check_wrap(&mut rig, LOG_CAP as u16);

    // Restore small overflow
    let mut rig = Rig::activated();
    let saved: Vec<MedtrumRec> = (0..(LOG_SMALL + 10))
        .map(|i| MedtrumRec {
            rec_type: RecType::TIME_SYNC,
            t0: i as u32,
            t1: i as u32,
            ..Default::default()
        })
        .collect();
    rig.p.log.restore(PATCH, 100, &saved);
    assert_eq!(rig.p.log_oldest(), 110);
    assert_eq!(rig.p.log_newest(), 100 + LOG_SMALL as u16 + 9);
    assert_eq!(rig.p.log_get(110).unwrap().t0, 10);

    // Restore tail
    let mut rig = Rig::activated();
    rig.set_temp(40, 30);
    rig.set_bolus(4);
    rig.pass(20);
    rig.send(cmd::CANCEL_TEMP_BASAL, &[]);
    assert_eq!(rig.p.log_newest(), 4);
    let tail = [*rig.p.log_get(3).unwrap(), *rig.p.log_get(4).unwrap()];
    let want = rig.read_record(4, PATCH);

    let mut q = MedtrumPatch::new(rig.p.sn);
    q.delivery = rig.p.delivery.clone();
    q.status = rig.p.status;
    q.log.restore(PATCH, 3, &tail);
    let mut qrig = Rig {
        p: q,
        clock_ms: rig.clock_ms,
        seq: 0,
    };
    assert_eq!(qrig.p.log_newest(), 4);
    assert_eq!(qrig.p.log_oldest(), 3);
    assert_eq!(
        qrig.read_record(2, PATCH).response_code,
        response::NO_RECORD
    );
    let got = qrig.read_record(4, PATCH);
    assert_eq!(&got.data[6..got.len], &want.data[6..want.len]);
}

fn check_wrap(rig: &mut Rig, cap: u16) {
    assert_eq!(rig.p.log.capacity(), cap);
    for i in 0..(cap + 5) {
        rig.set_time(T0 + u32::from(i));
    }
    let newest = cap + 6;
    assert_eq!(rig.p.log_newest(), newest);
    assert_eq!(rig.p.log_oldest(), 7);
    assert_eq!(rig.p.status.storage_sequence, newest);
    assert_eq!(rig.read_record(6, PATCH).response_code, response::NO_RECORD);
    let r = rig.read_record(7, PATCH);
    assert_eq!(r.response_code, response::OK);
    assert_eq!(rd16(&r.data[16..18]), 7);
    let r = rig.read_record(newest, PATCH);
    assert_eq!(r.response_code, response::OK);
    assert_eq!(rd32(&r.data[D + 4..D + 8]), T0 + u32::from(cap) + 4);
}
