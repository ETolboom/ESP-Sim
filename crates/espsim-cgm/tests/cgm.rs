//! Host tests for the simulated Dexcom G6 transmitter, G7 sensor, and virtual person.
//! Ported from `test/host/test_cgm.c`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_cgm::*;

const AUTH_OK: [u8; 3] = [0x05, 0x01, 0x01];

fn hex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16).unwrap() as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

fn le16(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}

fn le32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

fn crc_ok(p: &[u8]) -> bool {
    p.len() > 2 && cgm_crc16(&p[..p.len() - 2]) == le16(&p[p.len() - 2..])
}

fn cstr(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).unwrap()
}

struct FakeIo {
    now: i64,
    sent: Vec<(CgmChr, Vec<u8>)>,
    advertising: bool,
    adv_name: String,
    disconnects: i32,
    saves: i32,
    utc_offset: i32,
    pump_total: i64,
    rng_state: u64,
}

impl FakeIo {
    fn new(now: i64) -> Self {
        Self {
            now,
            sent: Vec::new(),
            advertising: false,
            adv_name: String::new(),
            disconnects: 0,
            saves: 0,
            utc_offset: 0,
            pump_total: -1,
            rng_state: 0x1234_5678_9abc_def1,
        }
    }

    fn clear_sent(&mut self) {
        self.sent.clear();
    }

    fn find(&self, chr: CgmChr, op: u8, from: usize) -> Option<usize> {
        self.sent[from..]
            .iter()
            .position(|(c, p)| *c == chr && !p.is_empty() && p[0] == op)
            .map(|i| i + from)
    }

    fn count(&self, chr: CgmChr, op: u8) -> usize {
        self.sent
            .iter()
            .filter(|(c, p)| *c == chr && !p.is_empty() && p[0] == op)
            .count()
    }
}

impl CgmIo for FakeIo {
    fn send(&mut self, chr: CgmChr, data: &[u8]) {
        self.sent.push((chr, data.to_vec()));
    }

    fn disconnect(&mut self) {
        self.disconnects += 1;
    }

    fn advertise(&mut self, on: bool, name: &str, _addr: &[u8; 6]) {
        self.advertising = on;
        self.adv_name = name.to_string();
    }

    fn now(&self) -> i64 {
        self.now
    }

    fn random(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            let mut x = self.rng_state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.rng_state = x;
            *b = (x & 0xff) as u8;
        }
    }

    fn save(&mut self, _st: &CgmState) {
        self.saves += 1;
    }

    fn utc_offset(&self) -> i32 {
        self.utc_offset
    }

    fn pump_insulin(&mut self) -> i64 {
        self.pump_total
    }
}

fn connect(c: &mut Cgm, io: &mut FakeIo) {
    io.advertising = false;
    c.on_connect(io);
}

fn run(c: &mut Cgm, io: &mut FakeIo, seconds: i64) {
    for _ in 0..seconds {
        io.now += 1;
        c.tick(io);
    }
}

fn send_cmd(c: &mut Cgm, io: &mut FakeIo, p: &[u8]) {
    let mut m = p.to_vec();
    let crc = cgm_crc16(&m);
    m.extend_from_slice(&crc.to_le_bytes());
    c.on_write(io, CgmChr::Control, &m);
}

fn g6_start(c: &mut Cgm, io: &mut FakeIo, t: u32, code: Option<&str>) {
    let mut m = [0u8; 15];
    m[0] = 0x26;
    m[1..5].copy_from_slice(&t.to_le_bytes());
    let (a, b) = match code {
        Some(cs) => cgm_g6_code_values(cs).unwrap_or((1234, 5678)),
        None => (0, 0),
    };
    m[9..11].copy_from_slice(&a.to_le_bytes());
    m[11..13].copy_from_slice(&b.to_le_bytes());
    send_cmd(c, io, if code.is_some() { &m[..15] } else { &m[..9] });
}

fn g6_calibrate(c: &mut Cgm, io: &mut FakeIo, g: u16) -> u8 {
    io.clear_sent();
    let mut cal = [0u8; 7];
    cal[0] = 0x34;
    cal[1..3].copy_from_slice(&g.to_le_bytes());
    let t = (io.now - c.st.activated) as u32;
    cal[3..7].copy_from_slice(&t.to_le_bytes());
    send_cmd(c, io, &cal);
    if io.sent.len() == 1 && io.sent[0].1[0] == 0x35 {
        io.sent[0].1[2]
    } else {
        0xff
    }
}

fn login(c: &mut Cgm, io: &mut FakeIo, id: &str, slot: u8) -> bool {
    let d = io.disconnects;
    let tok = [0x01, 9, 8, 7, 6, 5, 4, 3, 2, slot];
    c.on_write(io, CgmChr::Auth, &tok);
    if io.disconnects != d {
        return false;
    }
    let mut v = [0u8; 32];
    c.on_read(io, CgmChr::Auth, &mut v);
    let mut ch = [0u8; 9];
    ch[0] = 0x04;
    let chal: [u8; 8] = v[9..17].try_into().unwrap();
    ch[1..9].copy_from_slice(&cgm_g6_hash(id, &chal));
    c.on_write(io, CgmChr::Auth, &ch);
    let n = c.on_read(io, CgmChr::Auth, &mut v);
    n == 3 && v[1] == 0x01
}

fn read_glucose(c: &mut Cgm, io: &mut FakeIo) -> bool {
    io.clear_sent();
    send_cmd(c, io, &[0x30]);
    io.find(CgmChr::Control, 0x31, 0).is_some()
}

fn request_backfill(c: &mut Cgm, io: &mut FakeIo, id: u8, start: u32, end: u32) {
    let mut m = [0u8; 18];
    m[0] = 0x50;
    m[1] = 0x05;
    m[2] = 0x02;
    m[3] = id;
    m[4..8].copy_from_slice(&start.to_le_bytes());
    m[8..12].copy_from_slice(&end.to_le_bytes());
    send_cmd(c, io, &m);
}

fn g6_ready() -> (Cgm, FakeIo) {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("8G1234"), io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);
    c.skip_warmup(&mut io);
    run(&mut c, &mut io, CGM_READING_INTERVAL);
    connect(&mut c, &mut io);
    io.clear_sent();
    (c, io)
}

#[test]
fn test_formats() {
    let vectors = [
        "2500470272007cff710001000000fa1d",
        "3100680a00008a715700cc0006ffc42a",
        "33002b290090012900ae00800050e929001225",
        "4b0001000011df2900005100037000f00009b6",
        "2700012bfd71002bfd710096fd71000f6a",
        "51000100b7ff52006604530032000000e6cb9805",
    ];
    for v in vectors {
        assert!(crc_ok(&hex(v)));
    }

    let tok: [u8; 8] = hex("0123456789abcdef").try_into().unwrap();
    let h = cgm_g6_hash("123456", &tok);
    assert_eq!(h.as_slice(), hex("e60d4a7999b0fbb2").as_slice());

    let mut st = CgmState {
        kind: CgmKind::G6 as u8,
        activated: 1_700_000_000,
        session_start: 1_700_000_000 + 0x71ff7c,
        ..CgmState::default()
    };
    let mut got = [0u8; 16];
    let n = cgm_g6_time_msg(&st, st.activated + 0x720247, &mut got);
    assert_eq!(
        &got[..n],
        hex("2500470272007cff710001000000fa1d").as_slice()
    );

    st.session_start = 0;
    let n = cgm_g6_time_msg(&st, st.activated + 0x71fd96, &mut got);
    assert_eq!(
        &got[..n],
        hex("250096fd7100ffffffff01000000226d").as_slice()
    );

    let r = CgmReading {
        t: (st.activated + 0x57718a) as u32,
        seq: 0x0a68,
        glucose: 204,
        state: 6,
        trend: -1,
    };
    let n = cgm_g6_glucose_msg(&st, &r, 0x31, &mut got);
    assert_eq!(
        &got[..n],
        hex("3100680a00008a715700cc0006ffc42a").as_slice()
    );

    let s7 = CgmState {
        kind: CgmKind::G7 as u8,
        activated: 1_700_000_000,
        ..CgmState::default()
    };
    let now = s7.activated + 0x0155c3;
    let r7 = CgmReading {
        t: (now - 6) as u32,
        seq: 0x0126,
        glucose: 138,
        state: 6,
        trend: 1,
    };
    let mut got7 = [0u8; 19];
    let n = cgm_g7_glucose_msg(&s7, &r7, now, &mut got7);
    assert_eq!(n, 19);
    assert_eq!(
        &got7[..16],
        hex("4e00c35501002601000106008a000601").as_slice()
    );
    assert_eq!(le16(&got7[16..18]), 0xffff);

    let now = s7.activated + 0xcd;
    let w = CgmReading {
        t: (now - 5) as u32,
        seq: 3,
        glucose: 0,
        state: 2,
        trend: 0x7f,
    };
    cgm_g7_glucose_msg(&s7, &w, now, &mut got7);
    assert_eq!(
        &got7[..18],
        hex("4e00cd000000030000010500ffff027fffff").as_slice()
    );

    let b = CgmReading {
        t: (s7.activated + 0x00a145) as u32,
        seq: 0,
        glucose: 0x96,
        state: 6,
        trend: -4,
    };
    let mut bf = [0u8; 9];
    let n = cgm_g7_backfill_record(&s7, &b, &mut bf);
    assert_eq!(n, 9);
    assert_eq!(&bf[..7], hex("45a10000960006").as_slice());
    assert_eq!(bf[8], 0xfc);

    st.id[..6].copy_from_slice(b"81AB7Q");
    assert_eq!(cgm_name(&st), "Dexcom7Q");
    let mut s7 = s7;
    s7.id[..2].copy_from_slice(b"K3");
    assert_eq!(cgm_name(&s7), "DXCMK3");
    assert!(cgm_valid_g6_id("81AB7Q"));
    assert!(!cgm_valid_g6_id("81AB7"));
    assert!(!cgm_valid_g6_id("81ab7q"));
}

#[test]
fn test_g7() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G7, None, io.now, &mut io);
    assert_eq!(st.kind, CgmKind::G7 as u8);
    assert_eq!(cstr(&st.id).len(), 2);
    assert_eq!(st.addr[5] & 0xc0, 0xc0);
    let mut c = Cgm::new(st, &mut io);

    c.tick(&mut io);
    assert_eq!(c.st.n_hist, 1);
    assert_eq!(c.st.hist[0].state, CGM_STATE_WARMUP);
    assert!(io.advertising && io.adv_name.starts_with("DXCM"));
    run(&mut c, &mut io, 61);
    assert!(!io.advertising);

    c.set_glucose(&mut io, 150, 10);
    c.skip_warmup(&mut io);
    assert_eq!(cgm_current_state(&c.st, io.now), CGM_STATE_OK);
    run(&mut c, &mut io, 1);
    let r = c.st.hist[c.st.n_hist as usize - 1];
    assert_eq!(r.state, CGM_STATE_OK);
    assert_eq!(r.glucose, 150);
    assert_eq!(r.trend, 10);
    assert_eq!(c.st.glucose, 150);
    assert!(io.advertising);

    connect(&mut c, &mut io);
    assert!(!c.advertising);
    io.clear_sent();
    c.on_subscribe(&mut io, CgmChr::Auth, true);
    assert_eq!(io.sent.len(), 1);
    assert_eq!(io.sent[0].0, CgmChr::Auth);
    assert_eq!(io.sent[0].1.as_slice(), &AUTH_OK);
    c.on_subscribe(&mut io, CgmChr::Control, true);
    let g = io.find(CgmChr::Control, 0x4e, 0).unwrap();
    let m = &io.sent[g].1;
    assert_eq!(m.len(), 19);
    let ts = le32(&m[2..6]) as i64;
    let age = le16(&m[10..12]) as i64;
    assert_eq!(le16(&m[12..14]), 150);
    assert_eq!(m[14], 6);
    assert_eq!(io.now - ts, c.st.activated);
    assert_eq!(io.now - age, i64::from(r.t));
    assert_eq!(le16(&m[6..8]), r.seq as u16);

    io.clear_sent();
    c.on_subscribe(&mut io, CgmChr::Backfill, true);
    assert_eq!(io.sent.len(), 2);
    assert_eq!(io.sent[0].0, CgmChr::Backfill);
    assert_eq!(io.sent[0].1.len(), 9);
    assert_eq!(io.sent[0].1[6], CGM_STATE_WARMUP);
    assert_eq!(io.sent[1].0, CgmChr::Control);
    assert_eq!(io.sent[1].1[0], 0x59);

    io.clear_sent();
    c.on_write(&mut io, CgmChr::Control, &[0x52]);
    assert_eq!(io.sent.len(), 1);
    assert_eq!(io.sent[0].1.len(), 15);
    assert_eq!(io.sent[0].1[0], 0x52);
    assert_eq!(le32(&io.sent[0].1[2..6]), 907_200);
    assert_eq!(le16(&io.sent[0].1[6..8]), 27 * 60);

    run(&mut c, &mut io, 3);
    assert_eq!(io.disconnects, 1);
    c.on_disconnect(&mut io);
    run(&mut c, &mut io, 5);
    assert!(!io.advertising);

    c.set_signal_loss(&mut io, true);
    run(&mut c, &mut io, 3 * CGM_READING_INTERVAL);
    assert!(!io.advertising);
    c.set_signal_loss(&mut io, false);
    for _ in 0..CGM_READING_INTERVAL {
        if io.advertising {
            break;
        }
        run(&mut c, &mut io, 1);
    }
    assert!(io.advertising);
    connect(&mut c, &mut io);
    io.clear_sent();
    c.on_subscribe(&mut io, CgmChr::Auth, true);
    c.on_subscribe(&mut io, CgmChr::Control, true);
    c.on_subscribe(&mut io, CgmChr::Backfill, true);
    let recs = io
        .sent
        .iter()
        .filter(|(ch, _)| *ch == CgmChr::Backfill)
        .count();
    assert_eq!(recs, 3);
    assert!(
        io.find(CgmChr::Control, 0x59, 0).unwrap() > io.find(CgmChr::Control, 0x4e, 0).unwrap()
    );
    c.on_disconnect(&mut io);

    io.now = c.st.activated + 10 * 86_400 + 12 * 3600 + 1;
    c.tick(&mut io);
    let r = c.st.hist[c.st.n_hist as usize - 1];
    assert_eq!(r.state, CGM_STATE_G7_SESSION_ENDED);
    assert_eq!(r.glucose, 0);
}

#[test]
fn test_g6_passive() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("81AB7Q"), io.now, &mut io);
    assert_eq!(cstr(&st.id), "81AB7Q");
    let mut c = Cgm::new(st, &mut io);
    c.skip_warmup(&mut io);
    c.set_glucose(&mut io, 100, -20);
    c.set_signal_loss(&mut io, true);
    run(&mut c, &mut io, 2 * CGM_READING_INTERVAL);
    c.set_signal_loss(&mut io, false);
    run(&mut c, &mut io, CGM_READING_INTERVAL);
    assert!(io.advertising && io.adv_name == "Dexcom7Q");

    connect(&mut c, &mut io);
    io.clear_sent();
    c.on_subscribe(&mut io, CgmChr::Auth, true);
    c.on_subscribe(&mut io, CgmChr::Control, true);
    let t = io.find(CgmChr::Control, 0x25, 0).unwrap();
    let g = io.find(CgmChr::Control, 0x4f, 0).unwrap();
    assert!(g > t);
    assert_eq!(io.sent[t].1.len(), 16);
    assert!(crc_ok(&io.sent[t].1));
    assert_eq!(io.sent[g].1.len(), 16);
    assert!(crc_ok(&io.sent[g].1));
    let cur = le32(&io.sent[t].1[2..6]);
    let start = le32(&io.sent[t].1[6..10]);
    assert_eq!(io.now - i64::from(cur), c.st.activated);
    assert!(start <= cur && cur - start >= 2 * 3600);
    let r = c.st.hist[c.st.n_hist as usize - 1];
    assert_eq!(
        le32(&io.sent[g].1[6..10]),
        (i64::from(r.t) - c.st.activated) as u32
    );
    assert_eq!(le16(&io.sent[g].1[10..12]), r.glucose);
    assert_eq!(io.sent[g].1[12], 6);
    assert_eq!(io.sent[g].1[13] as i8, r.trend);
    assert!((-20..=20).contains(&r.trend));

    io.clear_sent();
    c.on_subscribe(&mut io, CgmChr::Backfill, true);
    let mut buf = Vec::new();
    let mut frames = 0u8;
    for (ch, p) in &io.sent {
        if *ch == CgmChr::Backfill {
            assert_eq!(p[0], frames + 1);
            buf.extend_from_slice(p);
            frames += 1;
        }
    }
    let m = io.find(CgmChr::Control, 0x51, 0).unwrap();
    assert!(frames >= 1);
    let bm = &io.sent[m].1;
    assert_eq!(bm.len(), 20);
    assert!(crc_ok(bm));
    assert_eq!(le32(&bm[12..16]) as usize, buf.len());
    assert_eq!(le16(&bm[16..18]), cgm_crc16(&buf));

    let mut data = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        let fl = (buf.len() - off).min(20);
        data.extend_from_slice(&buf[off + 2..off + fl]);
        off += fl;
    }
    let nrec = (data.len() - 4) / 8;
    assert_eq!(nrec, 3);
    assert_eq!(le32(&data[4..8]), le32(&bm[4..8]));
    assert_eq!(
        le32(&data[4 + 8 * (nrec - 1)..8 + 8 * (nrec - 1)]),
        le32(&bm[8..12])
    );
    assert_eq!(le16(&data[8..10]), 100);

    io.clear_sent();
    send_cmd(&mut c, &mut io, &[0x4a]);
    assert_eq!(io.sent.len(), 1);
    assert_eq!(io.sent[0].1.len(), 19);
    assert_eq!(io.sent[0].1[0], 0x4b);
    assert!(crc_ok(&io.sent[0].1));
    assert_ne!(le16(&io.sent[0].1[13..15]), 180);
    c.on_disconnect(&mut io);
}

#[test]
fn test_g6_active() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("8G1234"), io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);
    c.tick(&mut io);
    connect(&mut c, &mut io);

    let tok = [0x01, 1, 2, 3, 4, 5, 6, 7, 8, 0x02];
    c.on_write(&mut io, CgmChr::Auth, &tok);
    let mut v = [0u8; 32];
    let n = c.on_read(&mut io, CgmChr::Auth, &mut v);
    assert_eq!(n, 17);
    assert_eq!(v[0], 0x03);
    let tslice: [u8; 8] = tok[1..9].try_into().unwrap();
    assert_eq!(&v[1..9], cgm_g6_hash("8G1234", &tslice).as_slice());

    let mut ch = [0u8; 9];
    ch[0] = 0x04;
    let chal: [u8; 8] = v[9..17].try_into().unwrap();
    ch[1..9].copy_from_slice(&cgm_g6_hash("8G1234", &chal));
    c.on_write(&mut io, CgmChr::Auth, &ch);
    let n = c.on_read(&mut io, CgmChr::Auth, &mut v);
    assert_eq!(&v[..n], &AUTH_OK);

    io.clear_sent();
    c.on_subscribe(&mut io, CgmChr::Control, true);
    assert_eq!(io.sent.len(), 0);

    io.now += 10;
    let start = [0x26, 5, 0, 0, 0, 0, 0, 0, 0];
    send_cmd(&mut c, &mut io, &start);
    assert_eq!(io.sent.len(), 1);
    assert_eq!(io.sent[0].1[0], 0x27);
    assert_eq!(io.sent[0].1.len(), 17);
    assert!(crc_ok(&io.sent[0].1));
    assert_eq!(c.st.session_start, c.st.activated + 5);

    io.clear_sent();
    send_cmd(&mut c, &mut io, &[0x24]);
    send_cmd(&mut c, &mut io, &[0x30]);
    send_cmd(&mut c, &mut io, &[0x32]);
    send_cmd(&mut c, &mut io, &[0x4a]);
    assert_eq!(io.sent.len(), 4);
    assert!(io.sent[0].1[0] == 0x25 && io.sent[0].1.len() == 16 && crc_ok(&io.sent[0].1));
    assert!(io.sent[1].1[0] == 0x31 && io.sent[1].1.len() == 16 && crc_ok(&io.sent[1].1));
    assert!(io.sent[2].1[0] == 0x33 && io.sent[2].1.len() == 19 && crc_ok(&io.sent[2].1));
    assert!(io.sent[3].1[0] == 0x4b && io.sent[3].1.len() == 19);
    assert!(c.sent_glucose);

    c.skip_warmup(&mut io);
    io.clear_sent();
    let cal = [0x34, 110, 0, 20, 0, 0, 0];
    send_cmd(&mut c, &mut io, &cal);
    assert_eq!(io.sent.len(), 1);
    assert!(io.sent[0].1[0] == 0x35 && io.sent[0].1.len() == 5 && crc_ok(&io.sent[0].1));
    assert_eq!(io.sent[0].1[2], 0x06);
    send_cmd(&mut c, &mut io, &[0x32]);
    assert_eq!(io.sent.len(), 2);
    assert_eq!(le16(&io.sent[1].1[11..13]), 110);
    assert_eq!(le32(&io.sent[1].1[13..17]), 20);

    let mut tok2 = tok;
    tok2[9] = 0x01;
    c.on_write(&mut io, CgmChr::Auth, &tok2);
    c.on_read(&mut io, CgmChr::Auth, &mut v);
    let bad = [0x04u8; 9];
    c.on_write(&mut io, CgmChr::Auth, &bad);
    let n = c.on_read(&mut io, CgmChr::Auth, &mut v);
    assert_eq!(n, 3);
    assert_eq!(v[0], 0x05);
    assert_ne!(v[1], 0x01);

    io.clear_sent();
    let stop = [0x28, 50, 0, 0, 0];
    send_cmd(&mut c, &mut io, &stop);
    assert_eq!(io.sent.len(), 1);
    assert_eq!(io.sent[0].1[0], 0x29);
    assert_eq!(le32(&io.sent[0].1[7..11]), 0xffff_ffff);
    assert_eq!(cgm_current_state(&c.st, io.now), CGM_STATE_STOPPED);

    let d = io.disconnects;
    c.on_write(&mut io, CgmChr::Control, &[0x09]);
    assert_eq!(io.disconnects, d + 1);
}

#[test]
fn test_g6_codes() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("8G1234"), io.now, &mut io);
    assert_eq!(cstr(&st.code).len(), 4);
    assert!(cgm_g6_code_values(cstr(&st.code)).is_some());
    assert_eq!(cgm_g6_code_values("5915"), Some((3100, 3600)));
    assert_eq!(cgm_g6_code_values("1234"), None);
    assert_eq!(cgm_g6_code_values("0000"), None);
    let mut c = Cgm::new(st, &mut io);
    connect(&mut c, &mut io);

    send_cmd(&mut c, &mut io, &[0x28, 0x01, 0, 0, 0]);
    io.clear_sent();
    g6_start(&mut c, &mut io, 10, Some("1234"));
    assert_eq!(io.sent.len(), 1);
    assert!(io.sent[0].1[0] == 0x27 && io.sent[0].1[2] == 0x03 && crc_ok(&io.sent[0].1));
    assert_eq!(cgm_current_state(&c.st, io.now), CGM_STATE_STOPPED);

    let code = cstr(&c.st.code).to_string();
    io.clear_sent();
    g6_start(&mut c, &mut io, 20, Some(&code));
    assert_eq!(io.sent.len(), 1);
    assert_eq!(io.sent[0].1[2], 0x01);
    assert_eq!(c.st.start_mode, CgmG6Start::Code as u8);
    assert_eq!(g6_calibrate(&mut c, &mut io, 120), 0x0e);
    c.skip_warmup(&mut io);
    assert_eq!(cgm_current_state(&c.st, io.now), CGM_STATE_OK);

    send_cmd(&mut c, &mut io, &[0x28, 0x30, 0, 0, 0]);
    assert_eq!(cstr(&c.st.code).len(), 4);
    assert_eq!(g6_calibrate(&mut c, &mut io, 120), 0x0b);

    io.now += 600;
    let t = (io.now - c.st.activated) as u32;
    g6_start(&mut c, &mut io, t, None);
    assert_eq!(c.st.start_mode, CgmG6Start::NoCode as u8);
    c.skip_warmup(&mut io);
    assert_eq!(
        cgm_current_state(&c.st, io.now),
        CGM_STATE_G6_FIRST_CALIBRATION
    );
    assert_eq!(g6_calibrate(&mut c, &mut io, 20), 0x08);
    assert_eq!(
        cgm_current_state(&c.st, io.now),
        CGM_STATE_G6_FIRST_CALIBRATION
    );
    assert_eq!(g6_calibrate(&mut c, &mut io, 130), 0x06);
    assert_eq!(
        cgm_current_state(&c.st, io.now),
        CGM_STATE_G6_SECOND_CALIBRATION
    );
    assert_eq!(g6_calibrate(&mut c, &mut io, 128), 0x00);
    assert_eq!(cgm_current_state(&c.st, io.now), CGM_STATE_OK);

    io.now += 24 * 3600;
    assert_eq!(
        cgm_current_state(&c.st, io.now),
        CGM_STATE_G6_NEEDS_CALIBRATION
    );
    assert_eq!(g6_calibrate(&mut c, &mut io, 110), 0x00);
    assert_eq!(cgm_current_state(&c.st, io.now), CGM_STATE_OK);
}

#[test]
fn test_g6_slots() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("8G1234"), io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);
    c.skip_warmup(&mut io);
    run(&mut c, &mut io, CGM_READING_INTERVAL);
    assert!(io.advertising);

    connect(&mut c, &mut io);
    assert!(login(&mut c, &mut io, "8G1234", 0x02) && read_glucose(&mut c, &mut io));
    c.on_disconnect(&mut io);
    run(&mut c, &mut io, 1);
    assert!(io.advertising);

    connect(&mut c, &mut io);
    assert!(!login(&mut c, &mut io, "8G1234", 0x02));
    c.on_disconnect(&mut io);
    run(&mut c, &mut io, 1);
    assert!(io.advertising);

    connect(&mut c, &mut io);
    assert!(login(&mut c, &mut io, "8G1234", 0x01) && read_glucose(&mut c, &mut io));
    assert_eq!(c.st.delivered_rx, c.st.delivered);
    c.on_disconnect(&mut io);
    run(&mut c, &mut io, 1);
    assert!(!io.advertising);

    for _ in 0..CGM_READING_INTERVAL {
        if io.advertising {
            break;
        }
        run(&mut c, &mut io, 1);
    }
    connect(&mut c, &mut io);
    assert!(login(&mut c, &mut io, "8G1234", 0x01) && read_glucose(&mut c, &mut io));
    c.on_disconnect(&mut io);
    run(&mut c, &mut io, 20);
    assert!(io.advertising);
    connect(&mut c, &mut io);
    assert!(login(&mut c, &mut io, "8G1234", 0x02) && read_glucose(&mut c, &mut io));
    c.on_disconnect(&mut io);
    run(&mut c, &mut io, 1);
    assert!(!io.advertising);

    for _ in 0..CGM_READING_INTERVAL {
        if io.advertising {
            break;
        }
        run(&mut c, &mut io, 1);
    }
    connect(&mut c, &mut io);
    io.clear_sent();
    c.on_subscribe(&mut io, CgmChr::Control, true);
    assert!(io.find(CgmChr::Control, 0x4f, 0).is_some());
    assert!(login(&mut c, &mut io, "8G1234", 0x01) && read_glucose(&mut c, &mut io));
    assert_ne!(c.st.delivered_rx, c.st.delivered);
    c.on_disconnect(&mut io);
    run(&mut c, &mut io, 1);
    assert!(io.advertising);
    connect(&mut c, &mut io);
    assert!(login(&mut c, &mut io, "8G1234", 0x02) && read_glucose(&mut c, &mut io));
    c.on_disconnect(&mut io);
    run(&mut c, &mut io, 1);
    assert!(!io.advertising);

    for _ in 0..CGM_READING_INTERVAL {
        if io.advertising {
            break;
        }
        run(&mut c, &mut io, 1);
    }
    let app = c.st.delivered;
    connect(&mut c, &mut io);
    c.on_subscribe(&mut io, CgmChr::Control, true);
    c.on_disconnect(&mut io);
    assert_ne!(c.st.delivered, app);
    run(&mut c, &mut io, 70);

    for _ in 0..CGM_READING_INTERVAL {
        if io.advertising {
            break;
        }
        run(&mut c, &mut io, 1);
    }
    connect(&mut c, &mut io);
    assert!(login(&mut c, &mut io, "8G1234", 0x02) && read_glucose(&mut c, &mut io));
    c.on_disconnect(&mut io);
    run(&mut c, &mut io, 1);
    assert!(io.advertising);
    run(&mut c, &mut io, 10);
    assert!(!io.advertising);
}

#[test]
fn test_g6_force() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("81AB7Q"), io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);
    c.skip_warmup(&mut io);
    c.set_glucose(&mut io, 100, 0);
    run(&mut c, &mut io, 3 * 3600);
    assert_eq!(c.st.hist[c.st.n_hist as usize - 1].glucose, 100);

    connect(&mut c, &mut io);
    c.on_subscribe(&mut io, CgmChr::Auth, true);
    c.on_subscribe(&mut io, CgmChr::Control, true);
    c.on_disconnect(&mut io);
    let seq = c.st.hist[c.st.n_hist as usize - 1].seq;
    let mut distinct = 0;
    let mut last_g = -1i32;
    for k in 0..8u32 {
        c.force_advertise(&mut io);
        assert!(io.advertising);
        c.force_reading(&mut io);
        let r = c.st.hist[c.st.n_hist as usize - 1];
        assert_eq!(r.seq, seq + 1 + k);
        assert!((40..=400).contains(&r.glucose));
        assert_eq!(r.t, io.now as u32);
        if i32::from(r.glucose) != last_g {
            distinct += 1;
        }
        last_g = i32::from(r.glucose);
        connect(&mut c, &mut io);
        io.clear_sent();
        c.on_subscribe(&mut io, CgmChr::Auth, true);
        c.on_subscribe(&mut io, CgmChr::Control, true);
        c.on_subscribe(&mut io, CgmChr::Backfill, true);
        let g = io.find(CgmChr::Control, 0x4f, 0).unwrap();
        assert_eq!(le16(&io.sent[g].1[10..12]), r.glucose);
        let frames = io
            .sent
            .iter()
            .filter(|(ch, _)| *ch == CgmChr::Backfill)
            .count();
        assert!(frames == 0 || k > 0);
        c.on_disconnect(&mut io);
    }

    c.force_reading(&mut io);
    assert!(io.advertising);
    c.stop_advertise(&mut io);
    assert!(!io.advertising);
    run(&mut c, &mut io, 5);
    assert!(!io.advertising);
    c.force_advertise(&mut io);
    assert!(io.advertising);
    c.stop_advertise(&mut io);
    assert!(!io.advertising);
    assert!(distinct >= 6);
    run(&mut c, &mut io, CGM_READING_INTERVAL);
    assert!(c.st.hist[c.st.n_hist as usize - 1].seq > seq + 8);
}

#[test]
fn test_g6_battery_anubis() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("81AB7Q"), io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);

    c.st.activated = io.now - 31 * 86_400;
    let mut m = [0u8; 12];
    let n = cgm_g6_battery_msg(&c.st, io.now, &mut m);
    let want: [u8; 12] = [
        0x23, 0x00, 0x3c, 0x01, 0x2f, 0x01, 0xcd, 0x02, 0x1f, 0x24, 0x7b, 0xae,
    ];
    assert_eq!(n, 12);
    assert_eq!(m, want);
    assert!(crc_ok(&m));

    c.set_battery(&mut io, CgmBattery::Low);
    cgm_g6_battery_msg(&c.st, io.now, &mut m);
    assert_eq!(le16(&m[4..6]), 275);
    assert_eq!(le16(&m[2..4]), 300);
    assert_eq!(m[1], 0x81);
    c.set_battery(&mut io, CgmBattery::VeryLow);
    cgm_g6_battery_msg(&c.st, io.now, &mut m);
    assert_eq!(le16(&m[4..6]), 270);
    assert_eq!(m[1], 0x81);
    let mut g = [0u8; 16];
    let r = CgmReading {
        t: io.now as u32,
        seq: 1,
        glucose: 100,
        state: 6,
        trend: 0,
    };
    cgm_g6_glucose_msg(&c.st, &r, 0x4f, &mut g);
    assert_eq!(g[1], 0x81);
    assert!(crc_ok(&g));
    c.set_battery(&mut io, CgmBattery::Normal);
    cgm_g6_glucose_msg(&c.st, &r, 0x4f, &mut g);
    assert_eq!(g[1], 0);

    c.new_sensor(&mut io, CgmKind::G6, Some("81AB7Q"));
    assert_eq!(c.st.warmup_done - io.now, 2 * 3600);
    connect(&mut c, &mut io);
    io.clear_sent();
    send_cmd(&mut c, &mut io, &[0x22]);
    assert_eq!(io.sent.len(), 1);
    assert!(io.sent[0].1[0] == 0x23 && io.sent[0].1.len() == 12 && crc_ok(&io.sent[0].1));
    io.clear_sent();
    send_cmd(&mut c, &mut io, &[0x4a]);
    assert_eq!(io.sent[0].1.len(), 19);
    assert_eq!(le16(&io.sent[0].1[13..15]), 90);
    c.on_disconnect(&mut io);

    c.set_anubis(&mut io, true);
    assert_eq!(c.st.warmup_done - c.st.session_start, 50 * 60);
    connect(&mut c, &mut io);
    io.clear_sent();
    send_cmd(&mut c, &mut io, &[0x4a]);
    assert_eq!(le16(&io.sent[0].1[13..15]), 180);
    c.on_disconnect(&mut io);
    c.new_sensor(&mut io, CgmKind::G6, Some("81AB7Q"));
    assert!(c.st.anubis && c.st.warmup_done - c.st.session_start == 50 * 60);
    run(&mut c, &mut io, 49 * 60);
    assert_eq!(cgm_current_state(&c.st, io.now), CGM_STATE_WARMUP);
    run(&mut c, &mut io, 2 * 60);
    assert_eq!(cgm_current_state(&c.st, io.now), CGM_STATE_OK);
    c.set_anubis(&mut io, false);
    assert_eq!(cgm_current_state(&c.st, io.now), CGM_STATE_OK);

    c.set_anubis(&mut io, true);
    c.set_signal_loss(&mut io, false);
    run(&mut c, &mut io, CGM_READING_INTERVAL);
    connect(&mut c, &mut io);
    assert!(login(&mut c, &mut io, "81AB7Q", 0x02) && read_glucose(&mut c, &mut io));
    c.on_disconnect(&mut io);
    run(&mut c, &mut io, 1);
    connect(&mut c, &mut io);
    assert!(login(&mut c, &mut io, "81AB7Q", 0x03) && read_glucose(&mut c, &mut io));
    c.on_disconnect(&mut io);
}

#[test]
fn test_g6_bounce_loop() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("8G1234"), io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);
    c.skip_warmup(&mut io);
    run(&mut c, &mut io, CGM_READING_INTERVAL);
    assert!(io.advertising);
    connect(&mut c, &mut io);
    assert!(login(&mut c, &mut io, "8G1234", 0x02) && read_glucose(&mut c, &mut io));
    c.on_disconnect(&mut io);
    let mut bounces = 0;
    for _ in 0..30 {
        run(&mut c, &mut io, 2);
        if !io.advertising {
            break;
        }
        connect(&mut c, &mut io);
        assert!(!login(&mut c, &mut io, "8G1234", 0x02));
        c.on_disconnect(&mut io);
        bounces += 1;
    }
    assert!(!io.advertising && bounces <= 2);
}

#[test]
fn test_g6_passive_reconnect_loop() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("8G1234"), io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);
    c.skip_warmup(&mut io);
    run(&mut c, &mut io, CGM_READING_INTERVAL);
    assert!(io.advertising);
    connect(&mut c, &mut io);
    c.on_subscribe(&mut io, CgmChr::Auth, true);
    c.on_subscribe(&mut io, CgmChr::Control, true);
    assert!(login(&mut c, &mut io, "8G1234", 0x02));
    c.on_disconnect(&mut io);
    let mut links = 0;
    for _ in 0..30 {
        run(&mut c, &mut io, 1);
        if !io.advertising {
            break;
        }
        connect(&mut c, &mut io);
        c.on_subscribe(&mut io, CgmChr::Auth, true);
        c.on_subscribe(&mut io, CgmChr::Control, true);
        run(&mut c, &mut io, 1);
        c.on_disconnect(&mut io);
        links += 1;
    }
    assert!(!io.advertising && links <= 2);
}

#[test]
fn test_g6_lone_passive() {
    let (mut c, mut io) = g6_ready();
    c.on_subscribe(&mut io, CgmChr::Auth, true);
    assert_eq!(io.count(CgmChr::Auth, 0x05), 0);
    run(&mut c, &mut io, 2);
    assert_eq!(io.sent.len(), 1);
    assert_eq!(io.sent[0].1.as_slice(), &AUTH_OK);
    c.on_subscribe(&mut io, CgmChr::Control, true);
    let t = io.find(CgmChr::Control, 0x25, 0).unwrap();
    let g = io.find(CgmChr::Control, 0x4f, 0).unwrap();
    assert!(t > 0 && g > t);
    run(&mut c, &mut io, 5);
    assert_eq!(io.count(CgmChr::Auth, 0x05), 1);
}

#[test]
fn test_g6_xdrip_with_observer() {
    let (mut c, mut io) = g6_ready();
    c.on_subscribe(&mut io, CgmChr::Auth, true);
    let tok = [0x01, 1, 2, 3, 4, 5, 6, 7, 8, 0x02];
    c.on_write(&mut io, CgmChr::Auth, &tok);
    let a = io.find(CgmChr::Auth, 0x03, 0).unwrap();
    assert_eq!(io.sent[a].1.len(), 17);
    let tslice: [u8; 8] = tok[1..9].try_into().unwrap();
    assert_eq!(
        &io.sent[a].1[1..9],
        cgm_g6_hash("8G1234", &tslice).as_slice()
    );

    let mut ch = [0u8; 9];
    ch[0] = 0x04;
    let chal: [u8; 8] = io.sent[a].1[9..17].try_into().unwrap();
    ch[1..9].copy_from_slice(&cgm_g6_hash("8G1234", &chal));
    c.on_write(&mut io, CgmChr::Auth, &ch);
    let ok = io.find(CgmChr::Auth, 0x05, 0).unwrap();
    assert!(ok > a);
    assert_eq!(io.sent[ok].1.as_slice(), &AUTH_OK);

    c.on_subscribe(&mut io, CgmChr::Control, true);
    assert_eq!(io.count(CgmChr::Control, 0x4f), 0);
    send_cmd(&mut c, &mut io, &[0x30]);
    send_cmd(&mut c, &mut io, &[0x24]);
    assert_eq!(io.count(CgmChr::Control, 0x31), 1);
    assert_eq!(io.count(CgmChr::Control, 0x25), 1);
    run(&mut c, &mut io, 3);
    assert_eq!(io.count(CgmChr::Auth, 0x05), 1);
    assert_eq!(c.st.delivered, c.st.hist[c.st.n_hist as usize - 1].seq);
}

#[test]
fn test_g6_backfill_request() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("8G1234"), io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);
    c.skip_warmup(&mut io);
    c.set_glucose(&mut io, 100, 0);
    run(&mut c, &mut io, 4 * CGM_READING_INTERVAL);
    assert!(c.st.n_hist >= 4);
    connect(&mut c, &mut io);
    assert!(login(&mut c, &mut io, "8G1234", 0x01) && read_glucose(&mut c, &mut io));

    let last = c.st.n_hist as usize - 1;
    let first = last - 3;
    let start = (i64::from(c.st.hist[first].t) - c.st.activated) as u32;
    let end = (i64::from(c.st.hist[last].t) - c.st.activated) as u32;
    io.clear_sent();
    request_backfill(&mut c, &mut io, 7, start, end);
    let mut buf = Vec::new();
    let mut frames = 0u8;
    for (ch, p) in &io.sent {
        if *ch == CgmChr::Backfill {
            assert_eq!(p[0], frames + 1);
            assert_eq!(p[1], 7);
            buf.extend_from_slice(p);
            frames += 1;
        }
    }
    let m = io.find(CgmChr::Control, 0x51, 0).unwrap();
    assert!(frames >= 1);
    let bm = &io.sent[m].1;
    assert_eq!(bm.len(), 20);
    assert!(crc_ok(bm));
    assert_eq!(bm[3], 7);
    assert_eq!(le32(&bm[4..8]), start);
    assert_eq!(le32(&bm[8..12]), end);
    assert_eq!(le32(&bm[12..16]) as usize, buf.len());
    assert_eq!(le16(&bm[16..18]), cgm_crc16(&buf));

    let mut data = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        let fl = (buf.len() - off).min(20);
        data.extend_from_slice(&buf[off + 2..off + fl]);
        off += fl;
    }
    assert_eq!((data.len() - 4) / 8, 4);
    assert_eq!(le32(&data[4..8]), start);
    assert_eq!(le32(&data[4 + 8 * 3..8 + 8 * 3]), end);
    assert_eq!(le16(&data[8..10]), c.st.hist[first].glucose);

    io.clear_sent();
    request_backfill(&mut c, &mut io, 8, 0, 1);
    assert_eq!(io.sent.len(), 1);
    assert_eq!(io.sent[0].1[0], 0x51);
    assert!(crc_ok(&io.sent[0].1));
    assert_eq!(io.sent[0].1[3], 8);
    assert_eq!(le32(&io.sent[0].1[12..16]), 0);
    c.on_disconnect(&mut io);
}

#[test]
fn test_fixed_wave() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G6, Some("81AB7Q"), io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);
    c.skip_warmup(&mut io);
    c.set_glucose(&mut io, 100, 50);
    run(&mut c, &mut io, 3 * 3600);
    c.set_glucose(&mut io, 100, 50);
    let mut lo = 999u16;
    let mut hi = 0u16;
    let mut up = 0;
    let mut down = 0;
    for _ in 0..12 {
        run(&mut c, &mut io, CGM_READING_INTERVAL);
        let r = c.st.hist[c.st.n_hist as usize - 1];
        lo = lo.min(r.glucose);
        hi = hi.max(r.glucose);
        if r.trend > 0 {
            up += 1;
        }
        if r.trend < 0 {
            down += 1;
        }
    }
    assert!((145..=149).contains(&hi), "hi={hi}");
    assert!((51..=55).contains(&lo), "lo={lo}");
    assert!(up >= 4 && down >= 4 && c.st.glucose == 100);

    c.set_glucose(&mut io, 120, 0);
    run(&mut c, &mut io, 3 * CGM_READING_INTERVAL);
    let r = c.st.hist[c.st.n_hist as usize - 1];
    assert_eq!(r.glucose, 120);
    assert_eq!(r.trend, 0);
}

#[test]
fn test_next_reading_ahead() {
    let mut io = FakeIo::new(1_800_000_000);
    let mut st = cgm_state_fresh(CgmKind::G6, Some("81AB7Q"), io.now, &mut io);
    st.activated = io.now - 3 * 86_400;
    st.session_start = st.activated;
    st.warmup_done = st.activated;
    st.next_n = (3 * 86_400 / 60) as u32;
    let mut c = Cgm::new(st, &mut io);
    run(&mut c, &mut io, 1);
    assert_eq!(c.st.n_hist, 1);
    assert!(c.st.next_n <= (3 * 86_400 / CGM_READING_INTERVAL) as u32 + 1);
    run(&mut c, &mut io, CGM_READING_INTERVAL);
    assert_eq!(c.st.n_hist, 2);
    assert!(c.st.hist[1].t > c.st.hist[0].t);
}

#[test]
fn test_status() {
    let mut io = FakeIo::new(1_800_000_000);
    let st = cgm_state_fresh(CgmKind::G7, None, io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);
    c.tick(&mut io);
    let js = c.status_json(&io);
    assert!(js.starts_with('{') && js.ends_with('}'));
    assert!(js.contains("\"kind\":7") && js.contains("\"name\":\"DXCM"));
    let want_now = format!("\"now\":{},", io.now);
    assert!(js.contains(&want_now));
    assert!(js.contains("\"trend\":null,\"delta\":null}"));

    c.skip_warmup(&mut io);
    c.set_glucose(&mut io, 120, 20);
    run(&mut c, &mut io, 2 * CGM_READING_INTERVAL);
    let js = c.status_json(&io);
    let l1 = c.st.hist[c.st.n_hist as usize - 1];
    let l0 = c.st.hist[c.st.n_hist as usize - 2];
    let want = format!(
        "\"trend\":{},\"delta\":{}}}",
        l1.trend,
        i32::from(l1.glucose) - i32::from(l0.glucose)
    );
    assert!(js.contains("\"state\":6,") && js.contains(&want));

    c.st.hist[c.st.n_hist as usize - 2].seq -= 1;
    let js = c.status_json(&io);
    let want = format!("\"trend\":{},\"delta\":null}}", l1.trend);
    assert!(js.contains(&want));

    c.new_sensor(&mut io, CgmKind::G6, Some("81AB7Q"));
    assert_eq!(c.st.kind, CgmKind::G6 as u8);
    assert_eq!(cstr(&c.st.id), "81AB7Q");
    assert_eq!(c.st.n_hist, 0);

    c.new_sensor(&mut io, CgmKind::Off, None);
    c.tick(&mut io);
    assert!(!io.advertising);
}

#[cfg(feature = "person")]
fn person_days(
    source: CgmInsulin,
    days: i64,
    feed_basal: bool,
) -> (i32, i32, f64, f64, i32, i32, i32) {
    let midnight = 1_800_000_000 - (1_800_000_000 % 86_400);
    let mut io = FakeIo::new(midnight);
    io.pump_total = if source == CgmInsulin::Pump { 0 } else { -1 };
    let st = cgm_state_fresh(CgmKind::G7, None, io.now, &mut io);
    let mut c = Cgm::new(st, &mut io);
    c.skip_warmup(&mut io);
    c.set_pattern(&mut io, CgmPattern::Person, source, 45, 10, 80);

    let mut sum = 0.0f64;
    let mut sq = 0.0f64;
    let mut n = 0;
    let mut in_range = 0;
    let mut low = 0;
    let mut prev: Option<u32> = None;
    let mut lo = 1000;
    let mut hi = 0;
    let mut changes = 0;

    for s in 0..(days * 86_400) {
        io.now += 1;
        if feed_basal && s % 45 == 0 {
            io.pump_total += 1;
        }
        c.tick(&mut io);
        if c.st.n_hist != 0 {
            let r = c.st.hist[c.st.n_hist as usize - 1];
            if prev != Some(r.seq) {
                prev = Some(r.seq);
                if r.glucose == 0 {
                    continue;
                }
                let g = i32::from(r.glucose);
                lo = lo.min(g);
                hi = hi.max(g);
                sum += f64::from(g);
                sq += f64::from(g) * f64::from(g);
                n += 1;
                if (70..=180).contains(&g) {
                    in_range += 1;
                }
                if g < 70 {
                    low += 1;
                }
                if r.trend != 0 {
                    changes += 1;
                }
            }
        }
    }
    let mean = sum / f64::from(n);
    let sd = (sq / f64::from(n) - mean * mean).sqrt();
    (lo, hi, mean, sd, 100 * in_range / n, 100 * low / n, changes)
}

#[cfg(feature = "person")]
#[test]
fn test_person() {
    let (lo, hi, mean, sd, tir, _below, changes) = person_days(CgmInsulin::SelfDosed, 3, false);
    assert!(lo >= 40 && hi <= 400);
    assert!(sd > 15.0);
    assert!(mean > 90.0 && mean < 220.0);
    assert!(tir > 40);
    assert!(hi - lo > 80);
    assert!(changes > 100);

    let (_lo, _hi, mean, _sd, _tir, _below, _changes) = person_days(CgmInsulin::Pump, 2, true);
    assert!(mean > 150.0);

    let (_lo, hi, _mean, _sd, _tir, _below, _changes) = person_days(CgmInsulin::Pump, 1, false);
    assert!(hi >= 390);

    // Panel's Set moves the person's own glucose.
    {
        let mut io = FakeIo::new(1_800_000_000);
        io.pump_total = 0;
        let st = cgm_state_fresh(CgmKind::G6, None, io.now, &mut io);
        let mut c = Cgm::new(st, &mut io);
        c.skip_warmup(&mut io);
        c.set_pattern(&mut io, CgmPattern::Person, CgmInsulin::Pump, 45, 10, 80);
        c.st.person.g_milli = 598_000;
        c.set_glucose(&mut io, 120, 0);
        assert_eq!(c.st.person.g_milli, 120_000);
        let seen = c.latest().map_or(0, |r| r.seq);
        let mut got = 0u16;
        for _ in 0..(20 * 60) {
            io.now += 1;
            c.tick(&mut io);
            if let Some(r) = c.latest() {
                if r.seq != seen && r.glucose != 0 {
                    got = r.glucose;
                    break;
                }
            }
        }
        assert!(got > 80 && got < 180, "got={got}");
    }

    // Exponential rapid-acting insulin curve check.
    {
        let mut iob = [[0.0f64; 5]; 2];
        let mut iob_basal = 0.0f64;
        let mut g = [[0i32; 5]; 2];
        let at = [60, 120, 240, 360, 0];
        for r in 0..2 {
            let start = 1_800_000_000 - (1_800_000_000 % 86_400) + 2 * 3600;
            let mut io = FakeIo::new(start);
            io.pump_total = 0;
            let mut st = cgm_state_fresh(CgmKind::G6, None, io.now, &mut io);
            st.person.rng = 12_345;
            let mut c = Cgm::new(st, &mut io);
            c.skip_warmup(&mut io);
            c.set_glucose(&mut io, 250, 0);
            c.set_pattern(&mut io, CgmPattern::Person, CgmInsulin::Pump, 40, 10, 80);
            c.st.person.drift = 0;
            c.st.person.planned_day = io.now / 86_400;
            c.st.person.meals = [CgmMeal::default(); CGM_MEALS];
            run(&mut c, &mut io, 60);
            if r == 1 {
                io.pump_total += 100;
            }
            let mut k = 0;
            for m in 1..=360 {
                for s in 0..60 {
                    io.now += 1;
                    if s == 0 && m % 3 == 0 {
                        io.pump_total += 4;
                    }
                    c.tick(&mut io);
                }
                if m == at[k] {
                    let js = c.status_json(&io);
                    let pos = js.find("\"iob\":").unwrap() + 6;
                    let end = js[pos..].find(',').unwrap() + pos;
                    iob[r][k] = js[pos..end].parse().unwrap();
                    let pos2 = js.find("\"iobBasal\":").unwrap() + 11;
                    let end2 = js[pos2..].find(',').unwrap() + pos2;
                    iob_basal = js[pos2..end2].parse().unwrap();
                    g[r][k] = c.person_glucose();
                    k += 1;
                }
            }
        }
        let d60 = iob[1][0] - iob[0][0];
        let d120 = iob[1][1] - iob[0][1];
        let d240 = iob[1][2] - iob[0][2];
        assert!((d60 - 0.765).abs() < 0.04, "d60={d60}");
        assert!((d120 - 0.437).abs() < 0.04, "d120={d120}");
        assert!((d240 - 0.069).abs() < 0.03, "d240={d240}");
        assert!(((g[0][1] - g[1][1]) - 23).abs() <= 3);
        assert!(((g[0][3] - g[1][3]) - 40).abs() <= 2);
        assert!((iob_basal - 1.62).abs() < 0.03, "iob_basal={iob_basal}");
    }

    assert_eq!(cgm_food_name(0), "porridge with banana");
}
