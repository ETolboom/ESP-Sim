//! Host tests for `espsim-ypso`, ported verbatim from `test/host/test_ypso.c`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_crypto::{chacha20_rounds, chachapoly_seal, x25519, x25519_base};
use espsim_ypso::*;

struct TestIo {
    now: i64,
    saves: usize,
    rng_state: u64,
}

impl TestIo {
    fn new(now: i64) -> Self {
        Self {
            now,
            saves: 0,
            rng_state: 0x1234_5678_9abc_def0,
        }
    }
}

impl YpsoIo for TestIo {
    fn now(&self) -> i64 {
        self.now
    }
    fn utc_offset(&self) -> i32 {
        3600
    }
    fn save(&mut self, _st: &YpsoState) {
        self.saves += 1;
    }
    fn random(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            self.rng_state = self
                .rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.rng_state >> 32) as u8;
        }
    }
}

fn hex(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16).unwrap() as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

fn le32(p: &[u8]) -> u32 {
    u32::from_le_bytes(p[0..4].try_into().unwrap())
}

fn le16(p: &[u8]) -> u16 {
    u16::from_le_bytes(p[0..2].try_into().unwrap())
}

fn safevar(v: i32) -> [u8; 8] {
    let u = v as u32;
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&u.to_le_bytes());
    out[4..8].copy_from_slice(&(!u).to_le_bytes());
    out
}

struct Phone {
    key: [u8; 32],
    reboot: u32,
    write_counter: u64,
    read_counter: u64,
    encrypted: bool,
}

impl Phone {
    fn write(&mut self, y: &mut YpsoPump, io: &mut TestIo, c: YpsoChr, p: &[u8]) -> u8 {
        if !self.encrypted {
            return y.on_write(c, p, io);
        }
        let mut nonce = [0u8; 24];
        io.random(&mut nonce);
        self.write_counter += 1;
        let mut wire = [0u8; 200];
        let w = ypso_seal(
            &self.key,
            p,
            self.reboot,
            self.write_counter,
            &nonce,
            &mut wire,
        );
        let frames = w.div_ceil(19) as u8;
        let mut rc = 0;
        for f in 0..frames {
            let off = usize::from(f) * 19;
            let k = (w - off).min(19);
            let mut pkt = [0u8; 20];
            pkt[0] = ((f + 1) << 4) | frames;
            pkt[1..1 + k].copy_from_slice(&wire[off..off + k]);
            rc = y.on_write(c, &pkt[..1 + k], io);
            if rc != 0 {
                break;
            }
        }
        rc
    }

    fn read(
        &mut self,
        y: &mut YpsoPump,
        io: &mut TestIo,
        c: YpsoChr,
        out: &mut [u8],
    ) -> Result<usize, u8> {
        let mut pkt = [0u8; 32];
        let len = y.on_read(c, io, &mut pkt)?;
        if !self.encrypted {
            out[..len].copy_from_slice(&pkt[..len]);
            return Ok(len);
        }
        let mut wire = [0u8; 200];
        let frames = pkt[0] & 0x0f;
        let mut frame = pkt[0] >> 4;
        assert_eq!(frame, 1);
        wire[..len - 1].copy_from_slice(&pkt[1..len]);
        let mut w = len - 1;
        while frame < frames {
            let rlen = y.on_read(YpsoChr::ExtendedRead, io, &mut pkt)?;
            assert_eq!(pkt[0] >> 4, frame + 1);
            frame = pkt[0] >> 4;
            wire[w..w + rlen - 1].copy_from_slice(&pkt[1..rlen]);
            w += rlen - 1;
        }
        let (pl, reboot, counter) = ypso_open(&self.key, &wire[..w], out).ok_or(0xffu8)?;
        assert!(counter > self.read_counter);
        self.read_counter = counter;
        self.reboot = reboot;
        Ok(pl)
    }

    fn read_setting(&mut self, y: &mut YpsoPump, io: &mut TestIo, id: i32) -> i32 {
        let sv = safevar(id);
        assert_eq!(self.write(y, io, YpsoChr::SettingId, &sv), 0);
        let mut v = [0u8; 64];
        let n = self.read(y, io, YpsoChr::SettingValue, &mut v).unwrap();
        assert_eq!(n, 8);
        assert_eq!(le32(&v[4..8]), !le32(&v[0..4]));
        le32(&v[0..4]) as i32
    }
}

fn run(y: &mut YpsoPump, io: &mut TestIo, seconds: i64) {
    for _ in 0..seconds {
        io.now += 1;
        y.tick(io);
    }
}

fn hchacha(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut x = [0u32; 16];
    x[0] = 0x6170_7865;
    x[1] = 0x3320_646e;
    x[2] = 0x7962_2d32;
    x[3] = 0x6b20_6574;
    for i in 0..8 {
        x[4 + i] = le32(&key[4 * i..4 * i + 4]);
    }
    for i in 0..4 {
        x[12 + i] = le32(&nonce[4 * i..4 * i + 4]);
    }
    chacha20_rounds(&mut x);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[4 * i..4 * i + 4].copy_from_slice(&x[i].to_le_bytes());
        out[16 + 4 * i..20 + 4 * i].copy_from_slice(&x[12 + i].to_le_bytes());
    }
    out
}

fn read_offer(y: &mut YpsoPump, io: &mut TestIo) -> [u8; 64] {
    let mut pkt = [0u8; 32];
    let len = y.on_read(YpsoChr::NewPublicKey, io, &mut pkt).unwrap();
    let frames = pkt[0] & 0x0f;
    assert_eq!(pkt[0] >> 4, 1);
    assert_eq!(frames, 4);
    let mut offer = [0u8; 64];
    offer[..len - 1].copy_from_slice(&pkt[1..len]);
    let mut w = len - 1;
    for f in 2..=frames {
        let rlen = y.on_read(YpsoChr::ExtendedRead, io, &mut pkt).unwrap();
        assert_eq!(pkt[0] >> 4, f);
        offer[w..w + rlen - 1].copy_from_slice(&pkt[1..rlen]);
        w += rlen - 1;
    }
    assert_eq!(w, 64);
    offer
}

fn write_blob(
    y: &mut YpsoPump,
    io: &mut TestIo,
    offer: &[u8; 64],
    server: &[u8; 32],
    counter: u64,
) -> (u8, [u8; 32]) {
    let server_pub = x25519_base(server);
    let shared = x25519(server, offer[32..64].try_into().unwrap());
    let ks = hchacha(&shared, &[0u8; 16]);
    let mut pt = [0u8; 76];
    pt[..32].copy_from_slice(&offer[..32]);
    let ttl: u32 = 28 * 86400;
    pt[32..36].copy_from_slice(&ttl.to_le_bytes());
    pt[36..68].copy_from_slice(&server_pub);
    pt[68..76].copy_from_slice(&counter.to_le_bytes());
    let mut nonce = [0u8; 24];
    io.random(&mut nonce);
    let sub = hchacha(&ks, nonce[..16].try_into().unwrap());
    let mut n12 = [0u8; 12];
    n12[4..12].copy_from_slice(&nonce[16..24]);
    let mut blob = [0u8; 116];
    chachapoly_seal(&sub, &n12, &pt, &mut blob).unwrap();
    blob[92..116].copy_from_slice(&nonce);

    let mut rc = 0;
    for f in 0..7u8 {
        let off = usize::from(f) * 19;
        let k = (116 - off).min(19);
        let mut pkt = [0u8; 20];
        pkt[0] = ((f + 1) << 4) | 7;
        pkt[1..1 + k].copy_from_slice(&blob[off..off + k]);
        rc = y.on_write(YpsoChr::WriteChallenge, &pkt[..1 + k], io);
        if rc != 0 {
            break;
        }
    }
    (rc, ks)
}

#[test]
fn test_ypso_vectors() {
    let d: Vec<u8> = (0..17u8).collect();
    assert_eq!(ypso_crc16(&d), 0x8f1e);

    let key: [u8; 32] = (0..32u8).collect::<Vec<_>>().try_into().unwrap();
    let mut frame = hex(
        "873858d502cde7d78f6906561187572ee28bc6380dd1d0e092b58d09876aea28\
         292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    );
    assert_eq!(frame.len(), 55);
    let mut pt = [0u8; 64];
    let (len, reboot, counter) = ypso_open(&key, &frame, &mut pt).unwrap();
    assert_eq!(&pt[..len], &[0xaa, 0xbb, 0xcc]);
    assert_eq!((reboot, counter), (8, 2743));

    let mut again = [0u8; 64];
    let nonce: &[u8; 24] = frame[frame.len() - 24..].try_into().unwrap();
    let m = ypso_seal(&key, &[0xaa, 0xbb, 0xcc], 8, 2743, nonce, &mut again);
    assert_eq!(&again[..m], frame.as_slice());

    frame[3] ^= 1;
    assert!(ypso_open(&key, &frame, &mut pt).is_none());

    let u = ypso_uuid_le("fb349b5f-8000-0080-0010-0000adde0000");
    assert_eq!((u[0], u[2], u[3], u[15]), (0x00, 0xde, 0xad, 0xfb));

    assert!(ypso_has_svc(YpsoFw::V05, YpsoSvc::Crypto));
    assert!(!ypso_has_svc(YpsoFw::V65, YpsoSvc::Crypto));
    assert!(!ypso_has_svc(YpsoFw::V02, YpsoSvc::Control));
    assert!(ypso_has_chr(YpsoFw::V35, YpsoChr::EventValueAlt));
    assert!(!ypso_has_chr(YpsoFw::V05, YpsoChr::EventValueAlt));
}

#[test]
fn test_ypso_serial() {
    let mut io = TestIo::new(1_800_000_000);
    for _ in 0..200 {
        let st = YpsoState::fresh(YpsoFw::V65, &mut |b| io.random(b));
        assert!(st.serial >= 10_000_000 && st.serial - 10_000_000 <= 0xFF_FFFF);
        let mac = ypso_ble_address(st.serial).unwrap();
        assert_eq!(&mac[0..3], &[0xEC, 0x2A, 0xF0]);
    }
    assert_eq!(
        ypso_ble_address(10_054_321),
        Some([0xEC, 0x2A, 0xF0, 0x00, 0xD4, 0x31])
    );
    assert_eq!(
        ypso_ble_address(10_155_555),
        Some([0xEC, 0x2A, 0xF0, 0x02, 0x5F, 0xA3])
    );
    assert_eq!(
        ypso_ble_address(21_684_948),
        Some([0xEC, 0x2A, 0xF0, 0xB2, 0x4C, 0x54])
    );
    assert_eq!(ypso_ble_address(33_668_575), None);
    assert_eq!(ypso_ble_address(9_999_999), None);
}

#[test]
fn test_ypso_encrypted() {
    let mut io = TestIo::new(1_800_000_000);
    let mut st = YpsoState::fresh(YpsoFw::V05, &mut |b| io.random(b));
    st.serial = 12_345_678;
    let pw = st.password;
    let key = st.key;
    let initial_reboot = st.reboot;
    let mut y = YpsoPump::new(st, &mut io);
    let mut ph = Phone {
        key,
        reboot: initial_reboot,
        write_counter: 0,
        read_counter: 0,
        encrypted: true,
    };
    y.on_connect(&mut io);

    let mut v = [0u8; 64];
    assert_eq!(y.on_read(YpsoChr::MasterVersion, &mut io, &mut v), Ok(10));
    assert_eq!(&v[..10], b"V05.02.03\0");
    assert_eq!(y.on_read(YpsoChr::BaseVersion, &mut io, &mut v), Ok(3));
    assert_eq!(&v[..3], b"1.2");
    assert_eq!(y.on_read(YpsoChr::ControlVersion, &mut io, &mut v), Ok(3));
    assert_eq!(&v[..3], b"1.4");

    assert_eq!(
        ph.read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v),
        Err(status::INSUFFICIENT_AUTHORIZATION)
    );
    assert_eq!(y.on_write(YpsoChr::AuthPassword, &[0; 16], &mut io), 0);
    assert_eq!(
        ph.read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v),
        Err(status::INSUFFICIENT_AUTHORIZATION)
    );
    assert_eq!(y.on_write(YpsoChr::AuthPassword, &pw, &mut io), 0);

    assert_eq!(
        ph.read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v),
        Ok(20)
    );
    assert_eq!(v[0], 0x0a);
    assert_eq!(
        (le32(&v[1..5]), v[5], le32(&v[6..10]), le32(&v[10..14])),
        (16_000, 5, 80, 100)
    );
    assert_eq!(ypso_crc16(&v[..18]), le16(&v[18..20]));
    ph.write_counter = ph.read_counter;

    let lo = ph.read_setting(&mut y, &mut io, 62) as u16;
    let hi = ph.read_setting(&mut y, &mut io, 63) as u32;
    assert_eq!((hi << 16) | u32::from(lo), 12_345_678);
    assert_eq!(ph.read_setting(&mut y, &mut io, 14), 80);
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::SettingId, &safevar(99)),
        status::INVALID_ID
    );

    // 6-frame GetBolusStatus
    let mut pkt = [0u8; 32];
    assert_eq!(
        y.on_read(YpsoChr::GetBolusStatus, &mut io, &mut pkt)
            .unwrap(),
        20
    );
    assert_eq!(pkt[0], 0x16);
    for rest in 2..=6u8 {
        assert!(y.on_read(YpsoChr::ExtendedRead, &mut io, &mut pkt).is_ok());
        assert_eq!(pkt[0], (rest << 4) | 6);
    }
    ph.read_counter += 1;

    // 2.00 U bolus
    let mut b = [0u8; 15];
    b[0] = 200;
    b[12] = 0x01;
    let crc = ypso_crc16(&b[..13]);
    b[13..15].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::StartStopBolus, &b), 0);
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::StartStopBolus, &b),
        status::COMMAND_FAILED
    );
    b[13] ^= 1;
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::StartStopBolus, &b),
        status::VALUE_CORRUPT
    );
    run(&mut y, &mut io, 10);
    assert_eq!(
        ph.read(&mut y, &mut io, YpsoChr::GetBolusStatus, &mut v),
        Ok(44)
    );
    assert_eq!(ypso_crc16(&v[..42]), le16(&v[42..44]));
    assert_eq!((v[0], le32(&v[5..9]), le32(&v[9..13])), (1, 50, 200));
    run(&mut y, &mut io, 40);
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::GetBolusStatus, &mut v)
        .is_ok());
    assert_eq!(le32(&v[5..9]), le32(&v[9..13]));
    assert!(y.st.reservoir <= 16_000 - 200);

    // Temp basal
    let mut t = [0u8; 16];
    t[0..8].copy_from_slice(&safevar(150));
    t[8..16].copy_from_slice(&safevar(30));
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::StartStopTbr, &t), 0);
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::StartStopTbr, &t),
        status::INTERNAL_ERROR
    );
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v)
        .is_ok());
    assert_eq!((le32(&v[10..14]), le32(&v[14..18])), (150, 30));
    t[0..8].copy_from_slice(&safevar(100));
    t[8..16].copy_from_slice(&safevar(0));
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::StartStopTbr, &t), 0);
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v)
        .is_ok());
    assert_eq!(le32(&v[10..14]), 100);
    t[0..8].copy_from_slice(&safevar(150));
    t[8..16].copy_from_slice(&safevar(20));
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::StartStopTbr, &t),
        status::VALUE_INVALID
    );
    assert_eq!(ph.read_setting(&mut y, &mut io, 116), 500);
    assert_eq!(ph.read_setting(&mut y, &mut io, 117), 1440);
    assert_eq!(ph.read_setting(&mut y, &mut io, 118), 500);
    t[0..8].copy_from_slice(&safevar(510));
    t[8..16].copy_from_slice(&safevar(30));
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::StartStopTbr, &t),
        status::VALUE_INVALID
    );
    t[0..8].copy_from_slice(&safevar(500));
    t[8..16].copy_from_slice(&safevar(1440));
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::StartStopTbr, &t), 0);
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v)
        .is_ok());
    assert_eq!(le32(&v[10..14]), 500);
    t[0..8].copy_from_slice(&safevar(100));
    t[8..16].copy_from_slice(&safevar(0));
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::StartStopTbr, &t), 0);

    // Extended bolus
    b = [0u8; 15];
    b[0] = 100;
    b[4] = 30;
    b[12] = 0x02;
    let crc = ypso_crc16(&b[..13]);
    b[13..15].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::StartStopBolus, &b), 0);
    run(&mut y, &mut io, 15 * 60);
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::GetBolusStatus, &mut v)
        .is_ok());
    assert!(
        le32(&v[14..18]) != 0
            && le32(&v[22..26]) == 100
            && le32(&v[18..22]) == 50
            && le32(&v[38..42]) == 30
    );
    run(&mut y, &mut io, 16 * 60);
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::GetBolusStatus, &mut v)
        .is_ok());
    assert_eq!(le32(&v[14..18]), 0);

    // History
    assert_eq!(ph.read(&mut y, &mut io, YpsoChr::EventCount, &mut v), Ok(8));
    let count = le32(&v[0..4]) as i32;
    assert_eq!(count, 4);
    assert_eq!(
        ph.read(&mut y, &mut io, YpsoChr::EventValue, &mut v),
        Ok(19)
    );
    assert_eq!(ypso_crc16(&v[..17]), le16(&v[17..19]));
    assert_eq!((v[4], le16(&v[5..7]), le16(&v[15..17])), (3, 100, 0));
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::EventValue, &mut v)
        .is_ok());
    assert_eq!((v[4], le16(&v[15..17])), (32, 1));
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::EventIndex, &safevar(3)),
        0
    );
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::EventValue, &mut v)
        .is_ok());
    assert_eq!((v[4], le16(&v[5..7])), (2, 200));
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::EventIndex, &safevar(count)),
        status::ENTRY_INDEX_INVALID
    );

    // Clock
    assert_eq!(ph.read(&mut y, &mut io, YpsoChr::SystemDate, &mut v), Ok(4));
    assert_eq!(le16(&v[0..2]), 2027);
    assert_eq!(ph.read(&mut y, &mut io, YpsoChr::SystemTime, &mut v), Ok(3));
    assert!(v[0] < 24);
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::SystemTime, &[12, 0, 0]),
        0
    );
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::SystemTime, &mut v)
        .is_ok());
    assert!(v[0] == 12 && v[1] == 0 && v[2] <= 1);

    // Counters and wrong key
    ph.write_counter -= 5;
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::SettingId, &safevar(1)),
        status::COUNTER_ERROR
    );
    ph.write_counter += 100;
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::SettingId, &safevar(1)),
        0
    );
    ph.key[0] ^= 1;
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::SettingId, &safevar(1)),
        status::ENCRYPTION_FAILED
    );
    ph.key[0] ^= 1;

    // Reboot
    y.on_disconnect(&mut io);
    y.reboot(&mut io);
    y.on_connect(&mut io);
    assert_eq!(y.on_write(YpsoChr::AuthPassword, &pw, &mut io), 0);
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v)
        .is_ok());
    assert_eq!(ph.reboot, initial_reboot + 1);
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::SettingId, &safevar(1)),
        0
    );

    // Suspended: no bolus
    y.set_suspended(true, &mut io);
    b = [0u8; 15];
    b[0] = 100;
    b[12] = 0x01;
    let crc = ypso_crc16(&b[..13]);
    b[13..15].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::StartStopBolus, &b),
        status::COMMAND_FAILED
    );
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v)
        .is_ok());
    assert_eq!(v[0], 0x03);
}

#[test]
fn test_ypso_clear_open_cartridge_clock_and_kx() {
    let mut io = TestIo::new(1_800_000_000);
    let st = YpsoState::fresh(YpsoFw::V65, &mut |b| io.random(b));
    let pw = st.password;
    let mut y = YpsoPump::new(st, &mut io);
    let mut ph = Phone {
        key: [0; 32],
        reboot: 0,
        write_counter: 0,
        read_counter: 0,
        encrypted: false,
    };
    y.on_connect(&mut io);
    let mut v = [0u8; 64];
    assert_eq!(y.on_read(YpsoChr::ControlVersion, &mut io, &mut v), Ok(3));
    assert_eq!(&v[..3], b"1.0");
    assert!(y.on_read(YpsoChr::ExtendedRead, &mut io, &mut v).is_err());
    assert_eq!(y.on_write(YpsoChr::AuthPassword, &pw, &mut io), 0);
    assert_eq!(ph.read_setting(&mut y, &mut io, 2), 10);
    assert_eq!(
        ph.read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v),
        Ok(18)
    );
    assert_eq!(
        ph.read(&mut y, &mut io, YpsoChr::GetBolusStatus, &mut v),
        Ok(13)
    );

    let mut ext = [0u8; 15];
    ext[4] = 100;
    ext[8] = 30;
    ext[12] = 2;
    let ec = ypso_crc16(&ext[..13]);
    ext[13..15].copy_from_slice(&ec.to_le_bytes());
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::StartStopBolus, &ext),
        status::VALUE_CORRUPT
    );

    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::StartStopBolus, &safevar(100)),
        0
    );
    run(&mut y, &mut io, 30);
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::GetBolusStatus, &mut v)
        .is_ok());
    assert_eq!((le32(&v[1..5]), le32(&v[5..9])), (100, 100));

    assert_eq!(YpsoFw::V65.info().tbr_step, 1);
    assert_eq!(YpsoFw::V03.info().tbr_step, 1);
    assert_eq!(YpsoFw::V02.info().tbr_step, 10);

    let mut t = [0u8; 16];
    t[0..8].copy_from_slice(&safevar(150));
    t[8..16].copy_from_slice(&safevar(30));
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::StartStopTbr, &t), 0);
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::EventIndex, &[0, 0]), 0);
    assert_eq!(
        ph.write(&mut y, &mut io, YpsoChr::EventIndex, &safevar(0)),
        status::VALUE_INVALID
    );
    assert_eq!(
        ph.read(&mut y, &mut io, YpsoChr::EventValue, &mut v),
        Ok(19)
    );
    assert_eq!((v[4], le16(&v[5..7]), le16(&v[7..9])), (9, 150, 30));
    let (tbr_t, tbr_seq) = (le32(&v[0..4]), le32(&v[11..15]));
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::EventValue, &mut v)
        .is_ok());
    assert_eq!((v[4], le16(&v[5..7])), (2, 100));
    run(&mut y, &mut io, 300);
    t[0..8].copy_from_slice(&safevar(100));
    t[8..16].copy_from_slice(&safevar(0));
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::StartStopTbr, &t), 0);
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::EventIndex, &[0, 0]), 0);
    assert!(ph
        .read(&mut y, &mut io, YpsoChr::EventValue, &mut v)
        .is_ok());
    assert_eq!(
        (
            v[4],
            le32(&v[11..15]),
            le32(&v[0..4]),
            le16(&v[5..7]),
            le16(&v[7..9])
        ),
        (32, tbr_seq, tbr_t, 150, 5)
    );

    // Open mode
    y.set_open(true);
    y.on_connect(&mut io);
    assert_eq!(ph.read_setting(&mut y, &mut io, 2), 10);
    assert_eq!(y.on_write(YpsoChr::AuthPassword, &[0; 16], &mut io), 0);
    t[0..8].copy_from_slice(&safevar(235));
    t[8..16].copy_from_slice(&safevar(30));
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::StartStopTbr, &t), 0);
    y.set_open(false);
    y.on_disconnect(&mut io);
    y.on_connect(&mut io);
    assert_eq!(
        ph.read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v),
        Err(status::INSUFFICIENT_AUTHORIZATION)
    );

    // Cartridge change and run-dry alarm
    let st = YpsoState::fresh(YpsoFw::V65, &mut |b| io.random(b));
    let pw = st.password;
    let mut y = YpsoPump::new(st, &mut io);
    y.on_connect(&mut io);
    assert_eq!(y.on_write(YpsoChr::AuthPassword, &pw, &mut io), 0);
    assert!(y.change_cartridge(16_000, &mut io).is_some());
    assert!(y.prime_line(1000, &mut io).is_some());
    y.set_reservoir(2, &mut io);
    run(&mut y, &mut io, 120);
    assert_eq!(y.st.reservoir, 0);
    assert!(y.st.suspended);
    assert_eq!(ph.read(&mut y, &mut io, YpsoChr::AlarmCount, &mut v), Ok(8));
    assert_eq!(le32(&v[0..4]), 1);
    assert_eq!(ph.write(&mut y, &mut io, YpsoChr::AlarmIndex, &[0, 0]), 0);
    assert_eq!(
        ph.read(&mut y, &mut io, YpsoChr::AlarmValue, &mut v),
        Ok(19)
    );
    assert_eq!(v[4], 104);
    assert!(y.prime_line(1000, &mut io).is_some());
    assert!(y.change_cartridge(16_000, &mut io).is_none());
    assert!(y.prime_line(1000, &mut io).is_none());
    assert!(y.fill_cannula(30, &mut io).is_none());
    assert_eq!(y.st.reservoir, 16_000 - 1000 - 30);
    assert!(y.fill_cannula(20_000, &mut io).is_some());
    y.set_reservoir(-1, &mut io);
    assert_eq!((y.st.n_alarms, y.st.alarms[1].ev_type), (2, 103));

    // Clock sync
    let mut st = YpsoState::fresh(YpsoFw::V65, &mut |b| io.random(b));
    st.clock_offset = 10 * 86400 + 900;
    let mut y = YpsoPump::new(st, &mut io);
    let before = usize::from(y.st.n_events);
    assert!(y.clock_to_local(&mut io));
    assert_eq!(y.st.clock_offset, 0);
    assert_eq!(usize::from(y.st.n_events), before + 2);
    assert_eq!(
        (y.st.events[before].ev_type, y.st.events[before + 1].ev_type),
        (12, 13)
    );
    assert!(!y.clock_to_local(&mut io));
    let res = y.st.reservoir;
    io.now += 5 * 86400;
    y.tick(&mut io);
    assert!(res - y.st.reservoir <= 1);
    io.now -= 5 * 86400;

    // Key exchange
    let st = YpsoState::fresh(YpsoFw::V05, &mut |b| io.random(b));
    let old_key = st.key;
    let pw = st.password;
    let server_priv = st.server_priv;
    let mut y = YpsoPump::new(st, &mut io);
    y.set_open(true);
    y.on_connect(&mut io);
    assert_eq!(y.on_write(YpsoChr::AuthPassword, &pw, &mut io), 0);
    let offer = read_offer(&mut y, &mut io);
    assert_eq!(&offer[32..64], &ypso_pump_public(&y.st));
    let (rc, _) = write_blob(&mut y, &mut io, &offer, &[0x44; 32], 5);
    assert_eq!(rc, status::ENCRYPTION_FAILED);
    assert_eq!(y.st.key, old_key);
    let offer = read_offer(&mut y, &mut io);
    let (rc, session) = write_blob(&mut y, &mut io, &offer, &server_priv, 1_800_000_000_000);
    assert_eq!(rc, 0);
    assert_eq!(y.st.key, session);
    assert_ne!(y.st.key, old_key);
    let mut ph_enc = Phone {
        key: session,
        reboot: 0,
        write_counter: 0,
        read_counter: 0,
        encrypted: true,
    };
    assert_eq!(
        ph_enc.read(&mut y, &mut io, YpsoChr::GetSystemStatus, &mut v),
        Ok(20)
    );
    assert_eq!(ph_enc.read_setting(&mut y, &mut io, 2), 10);
    let (rc, _) = write_blob(&mut y, &mut io, &offer, &server_priv, 1_800_000_000_001);
    assert_eq!(rc, status::ENCRYPTION_FAILED);
    let offer = read_offer(&mut y, &mut io);
    let (rc, _) = write_blob(&mut y, &mut io, &offer, &server_priv, 1_800_000_000_000);
    assert_eq!(rc, status::COUNTER_ERROR);
    y.set_open(false);
    y.on_disconnect(&mut io);
    y.on_connect(&mut io);
    assert_eq!(
        y.on_read(YpsoChr::NewPublicKey, &mut io, &mut v),
        Err(status::INSUFFICIENT_AUTHORIZATION)
    );
}
