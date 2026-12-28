//! Optional JSON-Lines USB Serial/JTAG control bridge sharing [`crate::router`].
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

#[cfg(feature = "usb-control")]
mod inner {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::thread;

    use esp_idf_sys as sys;
    use espsim_protocol::{
        parse_request, CommandRoute, HelloResponse, LineAccumulator, UsbEvent, UsbReply,
        PROTOCOL_VERSION,
    };

    use crate::config;
    use crate::router::{self, RouteResponse};

    static JSON_MODE: AtomicBool = AtomicBool::new(false);
    static TX_LOCK: Mutex<()> = Mutex::new(());

    pub fn is_json_mode() -> bool {
        JSON_MODE.load(Ordering::Relaxed)
    }

    fn write_line(line: &str) {
        let _guard = TX_LOCK.lock().unwrap();
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        let mut off = 0usize;
        while off < buf.len() {
            let n = unsafe {
                sys::usb_serial_jtag_write_bytes(
                    buf[off..].as_ptr() as *const c_void,
                    buf.len() - off,
                    50,
                )
            };
            if n <= 0 {
                break;
            }
            off += n as usize;
        }
    }

    pub fn emit_log_event(line: &str) {
        if !is_json_mode() {
            return;
        }
        let ev = UsbEvent::Log {
            line: line.trim_end_matches(&['\r', '\n'][..]).to_string(),
        };
        if let Ok(json) = serde_json::to_string(&ev) {
            write_line(&json);
        }
    }

    pub fn start() {
        let mut cfg = sys::usb_serial_jtag_driver_config_t {
            tx_buffer_size: 1024,
            rx_buffer_size: 1024,
        };
        let err = unsafe { sys::usb_serial_jtag_driver_install(&mut cfg) };
        if err != esp_idf_sys::ESP_OK {
            log::warn!("usb: driver install returned {err}");
            return;
        }
        let _ = thread::Builder::new()
            .name("usb_ctl".into())
            .stack_size(8192)
            .spawn(|| {
                let mut acc = LineAccumulator::new();
                let mut chunk = [0u8; 256];
                loop {
                    let n = unsafe {
                        sys::usb_serial_jtag_read_bytes(
                            chunk.as_mut_ptr() as *mut c_void,
                            chunk.len() as u32,
                            100,
                        )
                    };
                    if n <= 0 {
                        continue;
                    }
                    for item in acc.push(&chunk[..n as usize]) {
                        let line = match item {
                            Ok(s) => s,
                            Err(e) => {
                                let reply = UsbReply::err(0, format!("frame error: {e:?}"));
                                if let Ok(json) = serde_json::to_string(&reply) {
                                    write_line(&json);
                                }
                                continue;
                            }
                        };
                        let trimmed = line.trim();
                        if !trimmed.starts_with('{') {
                            continue;
                        }
                        let req = match parse_request(trimmed) {
                            Ok(r) => r,
                            Err(e) => {
                                let reply = UsbReply::err(0, format!("bad json: {e}"));
                                if let Ok(json) = serde_json::to_string(&reply) {
                                    write_line(&json);
                                }
                                continue;
                            }
                        };
                        let route = CommandRoute::from_usb_cmd(&req.cmd);
                        let reply = if route == CommandRoute::Hello {
                            acc.enable_json_mode();
                            JSON_MODE.store(true, Ordering::SeqCst);
                            let hello = HelloResponse {
                                protocol_version: PROTOCOL_VERSION,
                                capabilities: config::build_capabilities(),
                                commands: CommandRoute::all_usb_commands()
                                    .iter()
                                    .map(|c| (*c).to_string())
                                    .collect(),
                            };
                            UsbReply::ok(
                                req.id,
                                serde_json::to_value(hello).unwrap_or(serde_json::Value::Null),
                            )
                        } else {
                            let body = if req.params.is_null() {
                                String::new()
                            } else {
                                serde_json::to_string(&req.params).unwrap_or_default()
                            };
                            match router::handle_route(route, &body, None) {
                                RouteResponse::Json(s) => {
                                    let val = serde_json::from_str(&s)
                                        .unwrap_or_else(|_| serde_json::Value::String(s));
                                    UsbReply::ok(req.id, val)
                                }
                                RouteResponse::Text { body, next_log } => {
                                    let mut obj = serde_json::Map::new();
                                    obj.insert("text".into(), serde_json::Value::String(body));
                                    if let Some(next) = next_log {
                                        obj.insert("next".into(), serde_json::Value::from(next));
                                    }
                                    UsbReply::ok(req.id, serde_json::Value::Object(obj))
                                }
                                RouteResponse::Error { status: _, message } => {
                                    UsbReply::err(req.id, message)
                                }
                            }
                        };
                        if let Ok(json) = serde_json::to_string(&reply) {
                            write_line(&json);
                        }
                    }
                }
            });
    }
}

#[cfg(feature = "usb-control")]
pub use inner::{emit_log_event, is_json_mode, start};

#[cfg(not(feature = "usb-control"))]
pub fn start() {}

#[cfg(not(feature = "usb-control"))]
pub fn emit_log_event(_line: &str) {}

#[cfg(not(feature = "usb-control"))]
pub fn is_json_mode() -> bool {
    false
}
