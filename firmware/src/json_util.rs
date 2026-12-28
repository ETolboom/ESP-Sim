//! Tiny shared wall-clock, timezone, RNG, and JSON helper functions.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use esp_idf_sys as sys;

pub fn now_ms() -> i64 {
    unsafe {
        let mut tv = std::mem::zeroed::<sys::timeval>();
        sys::gettimeofday(&mut tv, std::ptr::null_mut());
        (tv.tv_sec as i64) * 1000 + (tv.tv_usec as i64) / 1000
    }
}

pub fn now_s() -> i64 {
    unsafe { sys::time(std::ptr::null_mut()) as i64 }
}

pub fn utc_offset_s() -> i32 {
    unsafe {
        let t = sys::time(std::ptr::null_mut());
        let mut lt = std::mem::zeroed::<sys::tm>();
        let mut ut = std::mem::zeroed::<sys::tm>();
        sys::localtime_r(&t, &mut lt);
        sys::gmtime_r(&t, &mut ut);
        lt.tm_isdst = 0;
        let diff = sys::difftime(sys::mktime(&mut lt), sys::mktime(&mut ut));
        diff as i32
    }
}

pub fn random_bytes(out: &mut [u8]) {
    unsafe {
        sys::esp_fill_random(out.as_mut_ptr() as *mut _, out.len());
    }
}

pub fn random_u32() -> u32 {
    unsafe { sys::esp_random() }
}

pub fn format_local_clock() -> String {
    unsafe {
        let t = sys::time(std::ptr::null_mut());
        let mut lt = std::mem::zeroed::<sys::tm>();
        if sys::localtime_r(&t, &mut lt).is_null() {
            return String::new();
        }
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            lt.tm_year + 1900,
            lt.tm_mon + 1,
            lt.tm_mday,
            lt.tm_hour,
            lt.tm_min,
            lt.tm_sec
        )
    }
}

pub fn set_system_time_s(unix_s: i64) {
    unsafe {
        let tv = sys::timeval {
            tv_sec: unix_s as _,
            tv_usec: 0,
        };
        let _ = sys::settimeofday(&tv, std::ptr::null());
    }
}

pub fn set_tz_env(tz: &str) {
    if let Ok(c_tz) = std::ffi::CString::new(tz) {
        unsafe {
            sys::setenv(c"TZ".as_ptr(), c_tz.as_ptr(), 1);
            sys::tzset();
        }
    }
}

pub fn get_tz_env() -> String {
    unsafe {
        let p = sys::getenv(c"TZ".as_ptr());
        if p.is_null() {
            String::new()
        } else {
            std::ffi::CStr::from_ptr(p)
                .to_string_lossy()
                .into_owned()
        }
    }
}

pub fn json_escape(input: &str) -> String {
    serde_json::to_string(input).unwrap_or_else(|_| "\"\"".to_string())
}

pub fn parse_json_obj(body: &str) -> Option<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(body).ok()
}

pub fn j_str<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    v.get(key)?.as_str()
}

pub fn j_i64(v: &serde_json::Value, key: &str) -> Option<i64> {
    let field = v.get(key)?;
    if let Some(n) = field.as_i64() {
        Some(n)
    } else if let Some(b) = field.as_bool() {
        Some(i64::from(b))
    } else {
        None
    }
}

pub fn j_f64(v: &serde_json::Value, key: &str) -> Option<f64> {
    v.get(key)?.as_f64()
}

pub fn j_bool(v: &serde_json::Value, key: &str) -> Option<bool> {
    let field = v.get(key)?;
    if let Some(b) = field.as_bool() {
        Some(b)
    } else if let Some(n) = field.as_i64() {
        Some(n != 0)
    } else {
        None
    }
}

/// Convert a 128-bit UUID string into little-endian NimBLE byte order.
pub fn uuid_le(text: &str) -> [u8; 16] {
    let mut be = [0u8; 16];
    let mut n = 0usize;
    for b in text.bytes() {
        if n >= 32 {
            break;
        }
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => continue,
        };
        if n.is_multiple_of(2) {
            be[n / 2] = v << 4;
        } else {
            be[n / 2] |= v;
        }
        n += 1;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = be[15 - i];
    }
    out
}
