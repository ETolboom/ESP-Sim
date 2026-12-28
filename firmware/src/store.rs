//! Non-volatile storage (`nvs_flash`, namespace `"dashpod"`).
//!
//! Preserves all scalar/string keys (`wifi_ssid`, `wifi_pass`, `clock`, `tz`,
//! `pump`, `ypsoOpen`, `ypsoPeers`, `air_key`) and stores simulator states
//! cleanly as versioned blobs.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::CString;
use std::sync::Mutex;

use esp_idf_sys as sys;

static NVS_HANDLE: Mutex<sys::nvs_handle_t> = Mutex::new(0);

pub fn init() {
    unsafe {
        let mut err = sys::nvs_flash_init();
        if err == sys::ESP_ERR_NVS_NO_FREE_PAGES || err == sys::ESP_ERR_NVS_NEW_VERSION_FOUND {
            let _ = sys::nvs_flash_erase();
            err = sys::nvs_flash_init();
        }
        assert_eq!(err, sys::ESP_OK, "nvs_flash_init failed: {err}");
        let ns = CString::new("dashpod").unwrap();
        let mut handle: sys::nvs_handle_t = 0;
        let err = sys::nvs_open(ns.as_ptr(), sys::nvs_open_mode_t_NVS_READWRITE, &mut handle);
        assert_eq!(err, sys::ESP_OK, "nvs_open(dashpod) failed: {err}");
        *NVS_HANDLE.lock().unwrap() = handle;
    }
}

pub fn get_u8(key: &str, default: u8) -> u8 {
    let h = *NVS_HANDLE.lock().unwrap();
    let k = CString::new(key).unwrap();
    let mut v = default;
    let err = unsafe { sys::nvs_get_u8(h, k.as_ptr(), &mut v) };
    if err == sys::ESP_OK {
        v
    } else {
        default
    }
}

pub fn set_u8(key: &str, val: u8) {
    let h = *NVS_HANDLE.lock().unwrap();
    let k = CString::new(key).unwrap();
    unsafe {
        let _ = sys::nvs_set_u8(h, k.as_ptr(), val);
        let _ = sys::nvs_commit(h);
    }
}

pub fn get_i64(key: &str) -> Option<i64> {
    let h = *NVS_HANDLE.lock().unwrap();
    let k = CString::new(key).unwrap();
    let mut v = 0i64;
    let err = unsafe { sys::nvs_get_i64(h, k.as_ptr(), &mut v) };
    (err == sys::ESP_OK).then_some(v)
}

pub fn set_i64(key: &str, val: i64) {
    let h = *NVS_HANDLE.lock().unwrap();
    let k = CString::new(key).unwrap();
    unsafe {
        let _ = sys::nvs_set_i64(h, k.as_ptr(), val);
        let _ = sys::nvs_commit(h);
    }
}

pub fn get_str(key: &str) -> Option<String> {
    let h = *NVS_HANDLE.lock().unwrap();
    let k = CString::new(key).unwrap();
    let mut len: usize = 0;
    let err = unsafe { sys::nvs_get_str(h, k.as_ptr(), std::ptr::null_mut(), &mut len) };
    if err != sys::ESP_OK || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let err = unsafe { sys::nvs_get_str(h, k.as_ptr(), buf.as_mut_ptr() as *mut _, &mut len) };
    if err != sys::ESP_OK {
        return None;
    }
    while buf.last() == Some(&0) {
        buf.pop();
    }
    String::from_utf8(buf).ok()
}

pub fn set_str(key: &str, val: &str) {
    let h = *NVS_HANDLE.lock().unwrap();
    let k = CString::new(key).unwrap();
    let v = CString::new(val).unwrap_or_else(|_| CString::new("").unwrap());
    unsafe {
        let _ = sys::nvs_set_str(h, k.as_ptr(), v.as_ptr());
        let _ = sys::nvs_commit(h);
    }
}

pub fn erase(key: &str) {
    let h = *NVS_HANDLE.lock().unwrap();
    let k = CString::new(key).unwrap();
    unsafe {
        let _ = sys::nvs_erase_key(h, k.as_ptr());
        let _ = sys::nvs_commit(h);
    }
}

pub fn get_blob(key: &str) -> Option<Vec<u8>> {
    let h = *NVS_HANDLE.lock().unwrap();
    let k = CString::new(key).unwrap();
    let mut len: usize = 0;
    let err = unsafe { sys::nvs_get_blob(h, k.as_ptr(), std::ptr::null_mut(), &mut len) };
    if err != sys::ESP_OK || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let err = unsafe { sys::nvs_get_blob(h, k.as_ptr(), buf.as_mut_ptr() as *mut _, &mut len) };
    if err != sys::ESP_OK {
        return None;
    }
    buf.truncate(len);
    Some(buf)
}

pub fn set_blob(key: &str, data: &[u8]) -> bool {
    let h = *NVS_HANDLE.lock().unwrap();
    let k = CString::new(key).unwrap();
    let err = unsafe { sys::nvs_set_blob(h, k.as_ptr(), data.as_ptr() as *const _, data.len()) };
    if err == sys::ESP_OK {
        let cerr = unsafe { sys::nvs_commit(h) };
        if cerr != sys::ESP_OK {
            log::error!("store: commit {key} failed: {cerr}");
            return false;
        }
        true
    } else {
        log::error!("store: set_blob {key} ({} bytes) failed: {err}", data.len());
        false
    }
}

pub fn load_wifi() -> Option<(String, String)> {
    let ssid = get_str("wifi_ssid")?;
    if ssid.is_empty() {
        return None;
    }
    let pass = get_str("wifi_pass").unwrap_or_default();
    Some((ssid, pass))
}

pub fn save_wifi(ssid: &str, password: &str) {
    if ssid.is_empty() {
        erase("wifi_ssid");
        erase("wifi_pass");
    } else {
        set_str("wifi_ssid", ssid);
        set_str("wifi_pass", password);
    }
}

pub fn load_clock() -> Option<i64> {
    get_i64("clock")
}

pub fn save_clock(t: i64) {
    set_i64("clock", t);
}

pub fn load_tz() -> Option<String> {
    get_str("tz").filter(|s| !s.is_empty())
}

pub fn save_tz(tz: &str) {
    set_str("tz", tz);
}

pub fn load_pump() -> u8 {
    get_u8("pump", crate::config::default_pump_id())
}

pub fn save_pump(pump: u8) {
    set_u8("pump", pump);
}

pub fn load_ypso_open() -> bool {
    get_u8("ypsoOpen", 1) != 0
}

pub fn save_ypso_open(open: bool) {
    set_u8("ypsoOpen", u8::from(open));
}

pub fn load_ypso_peers() -> Vec<u8> {
    get_blob("ypsoPeers").unwrap_or_default()
}

pub fn save_ypso_peers(data: &[u8]) {
    if data.is_empty() {
        erase("ypsoPeers");
    } else {
        set_blob("ypsoPeers", data);
    }
}

pub fn load_air_key() -> Option<[u8; 32]> {
    let b = get_blob("air_key")?;
    b.try_into().ok()
}

pub fn save_air_key(key: Option<&[u8; 32]>) {
    match key {
        Some(k) => {
            set_blob("air_key", k);
        }
        None => erase("air_key"),
    }
}

pub fn nvs_stats() -> Option<(usize, usize, usize)> {
    let mut stats = sys::nvs_stats_t {
        used_entries: 0,
        free_entries: 0,
        available_entries: 0,
        total_entries: 0,
        namespace_count: 0,
    };
    let err = unsafe { sys::nvs_get_stats(std::ptr::null(), &mut stats) };
    (err == sys::ESP_OK).then_some((stats.used_entries, stats.total_entries, stats.free_entries))
}

/// Safe helper to save a `#[repr(C)]` or POD struct as raw bytes into NVS.
pub fn save_raw<T: Copy>(key: &str, val: &T) -> bool {
    let bytes = unsafe {
        std::slice::from_raw_parts(val as *const T as *const u8, std::mem::size_of::<T>())
    };
    set_blob(key, bytes)
}

/// Safe helper to load a `#[repr(C)]` or POD struct from NVS if exact length matches.
pub fn load_raw<T: Copy + Default>(key: &str) -> Option<T> {
    let bytes = get_blob(key)?;
    if bytes.len() != std::mem::size_of::<T>() {
        return None;
    }
    let mut out = T::default();
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            &mut out as *mut T as *mut u8,
            std::mem::size_of::<T>(),
        );
    }
    Some(out)
}
