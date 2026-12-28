//! YpsoPump simulator adapter (`pump-ypso`).
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

#[cfg(feature = "pump-ypso")]
mod inner {
    use std::sync::{Mutex, OnceLock};
    use std::thread;
    use std::time::Duration;

    use espsim_core::screen::SimStatus;
    use espsim_ypso::{
        ypso_ble_address, ypso_name, YpsoChr, YpsoFw, YpsoIo, YpsoPump, YpsoState,
        YPSO_STATE_VERSION,
    };

    use crate::json_util;
    use crate::store;

    static YPSO: OnceLock<Mutex<Box<YpsoPump>>> = OnceLock::new();

    const STATE_KEY: &str = "r_ypso_v1";

    struct EspYpsoIo;

    impl YpsoIo for EspYpsoIo {
        fn now(&self) -> i64 {
            json_util::now_s()
        }

        fn utc_offset(&self) -> i32 {
            json_util::utc_offset_s()
        }

        fn save(&mut self, st: &YpsoState) {
            save_state(st);
        }

        fn log(&mut self, msg: &str) {
            log::info!("ypso: {msg}");
        }

        fn random(&mut self, out: &mut [u8]) {
            json_util::random_bytes(out);
        }
    }

    pub fn save_state(st: &YpsoState) {
        let mut buf = Vec::with_capacity(2048);
        buf.push(st.version);
        buf.push(st.fw as u8);
        buf.extend_from_slice(&st.serial.to_le_bytes());
        buf.extend_from_slice(&st.key);
        buf.extend_from_slice(&st.password);
        buf.extend_from_slice(&st.reboot.to_le_bytes());
        buf.extend_from_slice(&st.read_counter.to_le_bytes());
        buf.extend_from_slice(&st.write_counter.to_le_bytes());
        buf.extend_from_slice(&st.clock_offset.to_le_bytes());
        buf.extend_from_slice(&st.reservoir.to_le_bytes());
        buf.push(st.battery);
        buf.push(u8::from(st.suspended));
        buf.push(st.profile);
        for v in &st.basal_a {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        for v in &st.basal_b {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        buf.extend_from_slice(&st.tbr_percent.to_le_bytes());
        buf.extend_from_slice(&st.tbr_minutes.to_le_bytes());
        buf.extend_from_slice(&st.tbr_start.to_le_bytes());
        buf.extend_from_slice(&st.bolus_seq.to_le_bytes());
        buf.extend_from_slice(&st.event_seq.to_le_bytes());
        buf.extend_from_slice(&st.delivered_total.to_le_bytes());
        buf.extend_from_slice(&st.server_priv);
        buf.extend_from_slice(&st.kx_counter.to_le_bytes());
        buf.extend_from_slice(&st.tbr_seq.to_le_bytes());
        buf.extend_from_slice(&st.alarm_seq.to_le_bytes());
        store::set_blob(STATE_KEY, &buf);
    }

    #[inline(never)]
    pub fn load_state() -> Option<YpsoState> {
        let buf = store::get_blob(STATE_KEY)?;
        if buf.len() < 1 + 1 + 4 + 32 + 16 + 4 + 8 + 8 + 8 + 4 + 3 + 192 + 16 + 12 + 32 + 16 {
            return None;
        }
        let mut i = 0usize;
        let rd_u8 = |b: &[u8], i: &mut usize| -> u8 {
            let v = b[*i];
            *i += 1;
            v
        };
        let rd_u32 = |b: &[u8], i: &mut usize| -> u32 {
            let v = u32::from_le_bytes(b[*i..*i + 4].try_into().unwrap());
            *i += 4;
            v
        };
        let rd_i32 = |b: &[u8], i: &mut usize| -> i32 { rd_u32(b, i) as i32 };
        let rd_u64 = |b: &[u8], i: &mut usize| -> u64 {
            let v = u64::from_le_bytes(b[*i..*i + 8].try_into().unwrap());
            *i += 8;
            v
        };
        let rd_i64 = |b: &[u8], i: &mut usize| -> i64 { rd_u64(b, i) as i64 };

        let version = rd_u8(&buf, &mut i);
        let fw_u8 = rd_u8(&buf, &mut i);
        if version != YPSO_STATE_VERSION || fw_u8 >= 5 {
            return None;
        }
        let mut rng = |out: &mut [u8]| json_util::random_bytes(out);
        let mut st = YpsoState::fresh(YpsoFw::from_u8(fw_u8), &mut rng);
        st.serial = rd_u32(&buf, &mut i);
        st.key.copy_from_slice(&buf[i..i + 32]);
        i += 32;
        st.password.copy_from_slice(&buf[i..i + 16]);
        i += 16;
        st.reboot = rd_u32(&buf, &mut i);
        st.read_counter = rd_u64(&buf, &mut i);
        st.write_counter = rd_u64(&buf, &mut i);
        st.clock_offset = rd_i64(&buf, &mut i);
        st.reservoir = rd_i32(&buf, &mut i);
        st.battery = rd_u8(&buf, &mut i);
        st.suspended = rd_u8(&buf, &mut i) != 0;
        st.profile = rd_u8(&buf, &mut i);
        for v in &mut st.basal_a {
            *v = rd_i32(&buf, &mut i);
        }
        for v in &mut st.basal_b {
            *v = rd_i32(&buf, &mut i);
        }
        st.tbr_percent = rd_i32(&buf, &mut i);
        st.tbr_minutes = rd_i32(&buf, &mut i);
        st.tbr_start = rd_i64(&buf, &mut i);
        st.bolus_seq = rd_u32(&buf, &mut i);
        st.event_seq = rd_u32(&buf, &mut i);
        st.delivered_total = rd_u32(&buf, &mut i);
        st.server_priv.copy_from_slice(&buf[i..i + 32]);
        i += 32;
        st.kx_counter = rd_u64(&buf, &mut i);
        st.tbr_seq = rd_u32(&buf, &mut i);
        st.alarm_seq = rd_u32(&buf, &mut i);
        Some(st)
    }

    pub fn prepare_select(fw_u8: u8, fresh: bool) -> Result<(), &'static str> {
        if fw_u8 >= 5 {
            return Err("fw is 0 to 4");
        }
        let mut st = if fresh {
            let mut rng = |out: &mut [u8]| json_util::random_bytes(out);
            crate::ble::forget_bonds();
            YpsoState::fresh(YpsoFw::from_u8(fw_u8), &mut rng)
        } else {
            load_state().unwrap_or_else(|| {
                let mut rng = |out: &mut [u8]| json_util::random_bytes(out);
                crate::ble::forget_bonds();
                YpsoState::fresh(YpsoFw::from_u8(fw_u8), &mut rng)
            })
        };
        st.fw = YpsoFw::from_u8(fw_u8);
        save_state(&st);
        Ok(())
    }

    #[inline(never)]
    pub fn start() -> (u8, String, Option<[u8; 6]>) {
        let st = load_state().unwrap_or_else(|| {
            let mut rng = |out: &mut [u8]| json_util::random_bytes(out);
            let s = YpsoState::fresh(YpsoFw::V65, &mut rng);
            save_state(&s);
            log::info!("ypso: new YpsoPump");
            s
        });
        let mut io = EspYpsoIo;
        let mut pump = Box::new(YpsoPump::new(st, &mut io));
        save_state(&pump.st);
        pump.set_open(store::load_ypso_open());
        if json_util::now_s() > 1_750_000_000 {
            pump.clock_to_local(&mut io);
        }
        let fw = pump.st.fw as u8;
        let name = ypso_name(&pump.st);
        let mac = ypso_ble_address(pump.st.serial);
        log::warn!(
            "ypso: simulating {name}, firmware {}: delivers nothing",
            pump.st.fw.info().master
        );
        let _ = YPSO.set(Mutex::new(pump));

        let _ = thread::Builder::new()
            .name("ypso".into())
            .stack_size(8192)
            .spawn(|| {
                let mut known_off = json_util::utc_offset_s();
                let mut last = json_util::now_s();
                loop {
                    let off = json_util::utc_offset_s();
                    let now = json_util::now_s();
                    if let Some(m) = YPSO.get() {
                        let mut p = m.lock().unwrap();
                        let mut io = EspYpsoIo;
                        if now < last - 5 {
                            p.st.clock_offset += last - now;
                            p.clock_to_local(&mut io);
                        }
                        if off != known_off {
                            p.st.clock_offset += i64::from(known_off - off);
                            known_off = off;
                            p.clock_to_local(&mut io);
                        }
                        p.tick(&mut io);
                    }
                    last = now;
                    thread::sleep(Duration::from_secs(1));
                }
            });

        (fw, name, mac)
    }

    pub fn active() -> bool {
        YPSO.get().is_some()
    }

    pub fn on_connect() {
        if let Some(m) = YPSO.get() {
            let mut io = EspYpsoIo;
            m.lock().unwrap().on_connect(&mut io);
        }
    }

    pub fn on_disconnect() {
        if let Some(m) = YPSO.get() {
            let mut io = EspYpsoIo;
            m.lock().unwrap().on_disconnect(&mut io);
        }
    }

    pub fn on_read(c: YpsoChr, out: &mut [u8]) -> Result<usize, u8> {
        let Some(m) = YPSO.get() else {
            return Err(0x0e);
        };
        let mut io = EspYpsoIo;
        m.lock().unwrap().on_read(c, &mut io, out)
    }

    pub fn on_write(c: YpsoChr, data: &[u8]) -> u8 {
        let Some(m) = YPSO.get() else {
            return 0x0e;
        };
        let mut io = EspYpsoIo;
        m.lock().unwrap().on_write(c, data, &mut io)
    }

    pub fn clock_changed() {
        if let Some(m) = YPSO.get() {
            let mut io = EspYpsoIo;
            m.lock().unwrap().clock_to_local(&mut io);
        }
    }

    pub fn delivered() -> u32 {
        YPSO.get()
            .map(|m| m.lock().unwrap().st.delivered_total)
            .unwrap_or(0)
    }

    pub fn status_json() -> String {
        let Some(m) = YPSO.get() else {
            return "{\"active\":false}".to_string();
        };
        let io = EspYpsoIo;
        let mut s = m.lock().unwrap().status_json(&io);
        if s.ends_with('}') {
            s.pop();
            let pk = crate::ble::passkey();
            if pk >= 0 {
                s.push_str(&format!(",\"passkey\":\"{pk:06}\",\"active\":true}}"));
            } else {
                s.push_str(",\"passkey\":null,\"active\":true}");
            }
        }
        s
    }

    pub fn history_text(max: usize) -> String {
        let Some(m) = YPSO.get() else {
            return "no YpsoPump\n".to_string();
        };
        let p = m.lock().unwrap();
        let mut out = format!(
            "{} entries, newest seq {}; index seq type stamp(pump wall) v0 v1 v2\n",
            p.st.n_events, p.st.event_seq
        );
        let n = usize::from(p.st.n_events).min(max);
        for i in 0..n {
            let e = &p.st.events[usize::from(p.st.n_events) - 1 - i];
            out.push_str(&format!(
                "{i:3} {:6} {:3} {} {} {} {}\n",
                e.seq, e.ev_type, e.t, e.v[0], e.v[1], e.v[2]
            ));
        }
        out
    }

    pub fn command(body: &str) -> Result<String, &'static str> {
        let m = YPSO.get().ok_or("the board is not a YpsoPump")?;
        let v = json_util::parse_json_obj(body).ok_or("bad json")?;
        let cmd = json_util::j_str(&v, "command").ok_or("want {\"command\": ...}")?;
        let mut io = EspYpsoIo;
        match cmd {
            "ypsoReservoir" => {
                let h = json_util::j_i64(&v, "hundredths").ok_or("missing hundredths")?;
                if !(-1..=30_000).contains(&h) {
                    return Err("hundredths is -1 (no cartridge) to 30000 (300 U)");
                }
                m.lock().unwrap().set_reservoir(h as i32, &mut io);
            }
            "ypsoCartridge" | "ypsoPrimeLine" | "ypsoFillCannula" => {
                let h = json_util::j_i64(&v, "hundredths").ok_or("missing hundredths")?;
                if !(1..=30_000).contains(&h) {
                    return Err("hundredths is 1 to 30000 (0.01 to 300 U)");
                }
                let mut p = m.lock().unwrap();
                let err = match cmd {
                    "ypsoCartridge" => p.change_cartridge(h as i32, &mut io),
                    "ypsoPrimeLine" => p.prime_line(h as i32, &mut io),
                    _ => p.fill_cannula(h as i32, &mut io),
                };
                if let Some(e) = err {
                    return Err(e);
                }
            }
            "ypsoBattery" => {
                let lvl = json_util::j_i64(&v, "level").ok_or("missing level")?;
                if !(0..=6).contains(&lvl) {
                    return Err("level is 0 to 5 (x20%), or 6 (invalid)");
                }
                m.lock().unwrap().set_battery(lvl as u8, &mut io);
            }
            "ypsoSuspend" => {
                let on = json_util::j_bool(&v, "on").ok_or("want {\"on\": true|false}")?;
                m.lock().unwrap().set_suspended(on, &mut io);
            }
            "ypsoOpen" => {
                let on = json_util::j_bool(&v, "on").ok_or("want {\"on\": true|false}")?;
                m.lock().unwrap().set_open(on);
                store::save_ypso_open(on);
            }
            "ypsoReboot" => {
                m.lock().unwrap().reboot(&mut io);
            }
            "ypsoForgetBonds" => {
                crate::ble::forget_bonds();
                log::info!("ypso: Bluetooth bonds forgotten");
            }
            _ => return Err("unknown YpsoPump command"),
        }
        Ok(status_json())
    }

    pub fn display_status(s: &mut SimStatus) {
        let Some(m) = YPSO.get() else {
            return;
        };
        let (reservoir, suspended) = {
            let p = m.lock().unwrap();
            (p.st.reservoir, p.st.suspended)
        };
        s.name.set("Ypso");
        s.connected = crate::ble::pod_connected();
        let pk = crate::ble::passkey();
        let text = if pk >= 0 {
            format!("PIN {pk:06}")
        } else if reservoir < 0 {
            "no cartridge".into()
        } else if suspended {
            "suspended".into()
        } else {
            format!("{}.{:02}U left", reservoir / 100, reservoir % 100)
        };
        s.state.set(&text);
    }
}

#[cfg(feature = "pump-ypso")]
pub use inner::*;

#[cfg(not(feature = "pump-ypso"))]
pub fn active() -> bool {
    false
}
#[cfg(not(feature = "pump-ypso"))]
pub fn clock_changed() {}
#[cfg(not(feature = "pump-ypso"))]
pub fn delivered() -> u32 {
    0
}
#[cfg(not(feature = "pump-ypso"))]
pub fn status_json() -> String {
    "{\"active\":false}".to_string()
}
#[cfg(not(feature = "pump-ypso"))]
pub fn history_text(_max: usize) -> String {
    "no YpsoPump\n".to_string()
}
#[cfg(not(feature = "pump-ypso"))]
pub fn prepare_select(_fw: u8, _fresh: bool) -> Result<(), &'static str> {
    Err("YpsoPump is not compiled into this firmware")
}
#[cfg(not(feature = "pump-ypso"))]
pub fn command(_body: &str) -> Result<String, &'static str> {
    Err("YpsoPump is not compiled into this firmware")
}
