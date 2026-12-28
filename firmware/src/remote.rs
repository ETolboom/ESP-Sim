//! In-RAM log ring (`GET /log`, USB `log`) and OTA firmware upload (`POST /ota`)
//! with 60-second rollback verification timer.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::{c_char, c_void, CStr};
use std::sync::Mutex;

use esp_idf_sys as sys;

use crate::config::ESPSIM_LOG_KB;

const RING_LEN: usize = ESPSIM_LOG_KB * 1024;

struct LogRing {
    buf: Vec<u8>,
    total: u32,
}

static RING: Mutex<Option<LogRing>> = Mutex::new(None);

/// Custom `log::Log` wrapper that tees log lines into the circular ring (and
/// optional USB JSON-Lines stream) while forwarding to stdout.
struct TeeLogger;

impl log::Log for TeeLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!(
            "[{}] {}: {}\n",
            record.level(),
            record.target(),
            record.args()
        );
        append_log(line.as_bytes());
        if crate::usb::is_json_mode() {
            crate::usb::emit_log_event(&line);
        } else {
            print!("{line}");
        }
    }

    fn flush(&self) {}
}

static LOGGER: TeeLogger = TeeLogger;

pub fn init_log() {
    *RING.lock().unwrap() = Some(LogRing {
        buf: vec![0u8; RING_LEN],
        total: 0,
    });
    let _ = log::set_logger(&LOGGER);
    log::set_max_level(log::LevelFilter::Info);
}

pub fn append_log(bytes: &[u8]) {
    if let Ok(mut guard) = RING.try_lock() {
        if let Some(ref mut r) = *guard {
            for &b in bytes {
                let idx = (r.total as usize) % RING_LEN;
                r.buf[idx] = b;
                r.total = r.total.wrapping_add(1);
            }
        }
    }
}

/// Returns `(next_offset, log_slice)` starting from `since`.
pub fn read_log_since(since: u32) -> (u32, Vec<u8>) {
    let guard = RING.lock().unwrap();
    let Some(ref r) = *guard else {
        return (0, Vec::new());
    };
    let end = r.total;
    let mut from = if since > end { 0 } else { since };
    if end.wrapping_sub(from) as usize > RING_LEN {
        from = end.wrapping_sub(RING_LEN as u32);
    }
    let count = end.wrapping_sub(from) as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(r.buf[(from.wrapping_add(i as u32) as usize) % RING_LEN]);
    }
    (end, out)
}

pub fn firmware_version_info() -> (String, String, u32) {
    unsafe {
        let desc = sys::esp_app_get_description();
        let date = CStr::from_ptr((*desc).date.as_ptr() as *const c_char)
            .to_string_lossy()
            .into_owned();
        let time = CStr::from_ptr((*desc).time.as_ptr() as *const c_char)
            .to_string_lossy()
            .into_owned();
        let ver = CStr::from_ptr((*desc).version.as_ptr() as *const c_char)
            .to_string_lossy()
            .into_owned();
        let part = sys::esp_ota_get_running_partition();
        let mut size = 0u32;
        if !part.is_null() {
            let pos = sys::esp_partition_pos_t {
                offset: (*part).address,
                size: (*part).size,
            };
            let mut meta = std::mem::zeroed::<sys::esp_image_metadata_t>();
            if sys::esp_image_verify(
                sys::esp_image_load_mode_t_ESP_IMAGE_VERIFY_SILENT,
                &pos,
                &mut meta,
            ) == sys::ESP_OK
            {
                size = meta.image_len;
            } else {
                size = (*part).size;
            }
        }
        (ver, format!("{date} {time}"), size)
    }
}

pub fn app_elf_etag() -> String {
    unsafe {
        let desc = sys::esp_app_get_description();
        let h = &(*desc).app_elf_sha256;
        format!(
            "\"{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\"",
            h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
        )
    }
}

extern "C" fn prove_timer_cb(_arg: *mut c_void) {
    unsafe {
        if sys::esp_ota_mark_app_valid_cancel_rollback() == sys::ESP_OK {
            log::info!("remote: this firmware stayed up a minute: kept");
        }
    }
}

pub fn start_ota_rollback_check() {
    let (ver, built, _size) = firmware_version_info();
    let run = unsafe { sys::esp_ota_get_running_partition() };
    let label = if !run.is_null() {
        unsafe { CStr::from_ptr((*run).label.as_ptr() as *const c_char) }
            .to_string_lossy()
            .into_owned()
    } else {
        "?".to_string()
    };
    log::info!("remote: firmware {ver} ({built}) in {label}; log at /log, new firmware at /ota");
    if let Some((used, total, free)) = crate::store::nvs_stats() {
        log::info!("remote: saved settings: {used} of {total} entries used ({free} free)");
    }
    let reason = unsafe { sys::esp_reset_reason() };
    log::info!("remote: restarted: reason {reason}");

    if !run.is_null() {
        let mut state: sys::esp_ota_img_states_t = 0;
        let err = unsafe { sys::esp_ota_get_state_partition(run, &mut state) };
        if err == sys::ESP_OK && state == sys::esp_ota_img_states_t_ESP_OTA_IMG_PENDING_VERIFY {
            log::warn!("remote: new firmware on trial: kept if it stays up a minute");
            let args = sys::esp_timer_create_args_t {
                callback: Some(prove_timer_cb),
                arg: std::ptr::null_mut(),
                dispatch_method: sys::esp_timer_dispatch_t_ESP_TIMER_TASK,
                name: c"prove".as_ptr(),
                skip_unhandled_events: false,
            };
            let mut timer: sys::esp_timer_handle_t = std::ptr::null_mut();
            unsafe {
                if sys::esp_timer_create(&args, &mut timer) == sys::ESP_OK {
                    let _ = sys::esp_timer_start_once(timer, 60 * 1_000_000);
                }
            }
        }
    }
}

pub fn ota_begin() -> Result<(sys::esp_ota_handle_t, *const sys::esp_partition_t), String> {
    let part = unsafe { sys::esp_ota_get_next_update_partition(std::ptr::null()) };
    if part.is_null() {
        return Err(
            "no second app slot: flash once over USB with the OTA partition table".to_string(),
        );
    }
    let mut handle: sys::esp_ota_handle_t = 0;
    let err =
        unsafe { sys::esp_ota_begin(part, sys::OTA_WITH_SEQUENTIAL_WRITES as usize, &mut handle) };
    if err != sys::ESP_OK {
        return Err(format!("esp_ota_begin failed: {err}"));
    }
    Ok((handle, part))
}

pub fn ota_write(handle: sys::esp_ota_handle_t, data: &[u8]) -> Result<(), String> {
    let err = unsafe { sys::esp_ota_write(handle, data.as_ptr() as *const c_void, data.len()) };
    if err != sys::ESP_OK {
        Err(format!("esp_ota_write failed: {err}"))
    } else {
        Ok(())
    }
}

pub fn ota_abort(handle: sys::esp_ota_handle_t) {
    unsafe {
        let _ = sys::esp_ota_abort(handle);
    }
}

pub fn ota_finish(
    handle: sys::esp_ota_handle_t,
    part: *const sys::esp_partition_t,
) -> Result<(), String> {
    let err = unsafe { sys::esp_ota_end(handle) };
    if err != sys::ESP_OK {
        return Err(format!("firmware refused (esp_ota_end {err})"));
    }
    let err = unsafe { sys::esp_ota_set_boot_partition(part) };
    if err != sys::ESP_OK {
        return Err(format!("esp_ota_set_boot_partition failed: {err}"));
    }
    Ok(())
}
