//! Stdio driver for `tools/tandemgen -check` live conformance testing against `faketandem`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use std::io::{self, BufRead, Write};

use espsim_tandem::{TandemIo, TandemPump, TandemState, TdChr, TdNote, TdPairingState};

struct StdioIo {
    now_ms: i64,
    seed: u32,
    dropping: bool,
}

impl TandemIo for StdioIo {
    fn now_ms(&self) -> i64 {
        self.now_ms
    }

    fn utc_offset_s(&self) -> i32 {
        0
    }

    fn random(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            self.seed = self
                .seed
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            *b = (self.seed >> 24) as u8;
        }
    }

    fn notify(&mut self, chr: TdChr, data: &[u8]) {
        print!("notify {} ", chr as u8);
        for b in data {
            print!("{b:02x}");
        }
        println!();
    }

    fn disconnect(&mut self) {
        self.dropping = true;
    }

    fn log(&mut self, msg: &str) {
        println!("log {msg}");
    }
}

fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16);
        let lo = (b[i + 1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push(((h << 4) | l) as u8),
            _ => break,
        }
        i += 2;
    }
    out
}

fn main() {
    let mut io_state = StdioIo {
        now_ms: 1_767_225_600_000,
        seed: 1,
        dropping: false,
    };
    let mut started = false;
    let mut pump = TandemPump::new(TandemState::default_state(), &mut io_state);

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["clock", t_str] => {
                if let Ok(t) = t_str.parse::<i64>() {
                    let first = !started;
                    started = true;
                    io_state.now_ms = t;
                    if first {
                        pump = TandemPump::new(TandemState::default_state(), &mut io_state);
                    }
                }
            }
            ["tick"] => {
                pump.tick(&mut io_state);
            }
            ["connect", mtu_str] => {
                if let Ok(mtu) = mtu_str.parse::<u16>() {
                    if !pump.on_connect(mtu) {
                        println!("refused");
                    }
                }
            }
            ["subscribe", chr_str, on_str] => {
                if let (Ok(c), Ok(on)) = (chr_str.parse::<u8>(), on_str.parse::<i32>()) {
                    if let Some(chr) = TdChr::from_u8(c) {
                        pump.on_subscribe(chr, on != 0);
                    }
                }
            }
            ["write", chr_str, hex] => {
                if let Ok(c) = chr_str.parse::<u8>() {
                    if let Some(chr) = TdChr::from_u8(c) {
                        let bytes = unhex(hex);
                        pump.on_write(&mut io_state, chr, &bytes);
                    }
                }
            }
            ["disconnect"] => {
                pump.on_disconnect();
            }
            ["key", hex] => {
                let bytes = unhex(hex);
                pump.set_authenticated(&bytes);
            }
            ["code", arg] => {
                if !pump.set_pairing_code(&mut io_state, arg) {
                    println!("log not a pairing code");
                }
            }
            ["pairing", p_str] => {
                if let Ok(v) = p_str.parse::<u8>() {
                    if let Some(st) = TdPairingState::from_u8(v) {
                        pump.set_pairing_state(&mut io_state, st);
                    }
                }
            }
            ["seed", s_str] => {
                if let Ok(s) = s_str.parse::<u32>() {
                    io_state.seed = s;
                }
            }
            ["reservoir", mu_str] => {
                if let Ok(mu) = mu_str.parse::<i64>() {
                    pump.set_reservoir(mu as f64 / 1000.0);
                }
            }
            ["battery", pct_str] => {
                if let Ok(pct) = pct_str.parse::<i32>() {
                    pump.set_battery(pct);
                }
            }
            ["raise", cat_str, bit_str, fault_str] => {
                if let (Ok(cat), Ok(bit), Ok(fault)) = (
                    cat_str.parse::<u8>(),
                    bit_str.parse::<u8>(),
                    fault_str.parse::<u32>(),
                ) {
                    if let Some(note) = TdNote::from_u8(cat) {
                        pump.raise(&mut io_state, note, bit, fault);
                    }
                }
            }
            ["basalcycle", on_str] => {
                if let Ok(on) = on_str.parse::<i32>() {
                    pump.set_basal_cycle(&mut io_state, on != 0);
                }
            }
            _ => {
                println!("log unknown command");
            }
        }
        if io_state.dropping {
            io_state.dropping = false;
            pump.on_disconnect();
            println!("dropped");
        }
        println!("ok");
        let _ = stdout.flush();
    }
}
