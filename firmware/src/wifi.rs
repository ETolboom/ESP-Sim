//! Wi-Fi station / SoftAP manager using `espsim_core::wifi_fallback`, plus SNTP.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::c_void;
use std::sync::Mutex;

use esp_idf_sys as sys;
use espsim_core::wifi_fallback::{WifiAction, WifiFallback, WifiPhase};

use crate::config::{ESPSIM_AP_PASSWORD, ESPSIM_AP_SSID_PREFIX, ESPSIM_WIFI_JOIN_TIMEOUT_S};

struct WifiState {
    fallback: WifiFallback,
    ap_started: bool,
    sta_joined: bool,
    sntp_started: bool,
    sta_ssid: String,
    sta_cfg: sys::wifi_config_t,
}

static STATE: Mutex<Option<WifiState>> = Mutex::new(None);

fn now_s() -> i64 {
    unsafe { sys::esp_timer_get_time() / 1_000_000 }
}

pub fn ap_credentials() -> (String, String) {
    let mut mac = [0u8; 6];
    unsafe {
        let _ = sys::esp_read_mac(mac.as_mut_ptr(), sys::esp_mac_type_t_ESP_MAC_WIFI_SOFTAP);
    }
    let ssid = format!("{ESPSIM_AP_SSID_PREFIX}-{:02X}{:02X}", mac[4], mac[5]);
    (ssid, ESPSIM_AP_PASSWORD.to_string())
}

pub fn sta_joined() -> bool {
    STATE.lock().unwrap().as_ref().is_some_and(|s| s.sta_joined)
}

pub fn ap_active() -> bool {
    STATE.lock().unwrap().as_ref().is_some_and(|s| s.ap_started)
}

pub fn saved_ssid() -> String {
    STATE
        .lock()
        .unwrap()
        .as_ref()
        .map(|s| s.sta_ssid.clone())
        .unwrap_or_default()
}

pub fn net_status() -> (String, String) {
    let (joined, ap_on, ssid) = {
        let guard = STATE.lock().unwrap();
        let Some(ref s) = *guard else {
            return (String::new(), String::new());
        };
        (s.sta_joined, s.ap_started, s.sta_ssid.clone())
    };
    let (label, ifkey) = if joined || !ap_on {
        (ssid, c"WIFI_STA_DEF")
    } else {
        let (ap_ssid, _) = ap_credentials();
        (ap_ssid, c"WIFI_AP_DEF")
    };
    let mut ip = String::new();
    if joined || ap_on {
        unsafe {
            let netif = sys::esp_netif_get_handle_from_ifkey(ifkey.as_ptr());
            if !netif.is_null() {
                let mut info = std::mem::zeroed::<sys::esp_netif_ip_info_t>();
                if sys::esp_netif_get_ip_info(netif, &mut info) == sys::ESP_OK && info.ip.addr != 0
                {
                    let b = info.ip.addr.to_le_bytes();
                    ip = format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
                }
            }
        }
    }
    (label, ip)
}

fn wifi_ok(err: sys::esp_err_t, what: &str) -> bool {
    if err != sys::ESP_OK {
        log::error!("wifi: {what}: err {err}");
    }
    err == sys::ESP_OK
}

fn start_ap() -> bool {
    let (ssid, pass) = ap_credentials();
    let mut ap_cfg = unsafe { std::mem::zeroed::<sys::wifi_config_t>() };
    let sb = ssid.as_bytes();
    let pb = pass.as_bytes();
    unsafe {
        ap_cfg.ap.ssid[..sb.len()].copy_from_slice(sb);
        ap_cfg.ap.ssid_len = sb.len() as u8;
        ap_cfg.ap.password[..pb.len()].copy_from_slice(pb);
        ap_cfg.ap.channel = 1;
        ap_cfg.ap.max_connection = 4;
        ap_cfg.ap.authmode = sys::wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK;
        if !wifi_ok(
            sys::esp_wifi_set_mode(sys::wifi_mode_t_WIFI_MODE_AP),
            "AP mode",
        ) || !wifi_ok(
            sys::esp_wifi_set_config(sys::wifi_interface_t_WIFI_IF_AP, &mut ap_cfg),
            "AP config",
        ) || !wifi_ok(sys::esp_wifi_start(), "AP start")
        {
            return false;
        }
    }
    if let Some(ref mut s) = *STATE.lock().unwrap() {
        s.ap_started = true;
    }
    crate::dns::start();
    log::warn!(
        "wifi: access point \"{ssid}\", password \"{pass}\": panel at http://192.168.4.1/, setup at http://192.168.4.1/setup"
    );
    true
}

fn set_station(mode: sys::wifi_mode_t) -> bool {
    let mut cfg = {
        let guard = STATE.lock().unwrap();
        let Some(ref s) = *guard else {
            return false;
        };
        s.sta_cfg
    };
    unsafe {
        wifi_ok(sys::esp_wifi_set_mode(mode), "STA mode")
            && wifi_ok(
                sys::esp_wifi_set_config(sys::wifi_interface_t_WIFI_IF_STA, &mut cfg),
                "STA config",
            )
    }
}

fn phones_on_ap() -> usize {
    let ap_on = ap_active();
    if !ap_on {
        return 0;
    }
    unsafe {
        let mut list = std::mem::zeroed::<sys::wifi_sta_list_t>();
        if sys::esp_wifi_ap_get_sta_list(&mut list) == sys::ESP_OK {
            list.num as usize
        } else {
            0
        }
    }
}

extern "C" fn on_time_sync(_tv: *mut sys::timeval) {
    #[cfg(feature = "pump-ypso")]
    if crate::store::load_pump() == crate::config::PUMP_YPSO {
        crate::ypso_app::clock_changed();
    }
}

fn on_got_ip(addr: u32) {
    let b = addr.to_le_bytes();
    log::warn!(
        "wifi: control panel at http://{}.{}.{}.{}/",
        b[0],
        b[1],
        b[2],
        b[3]
    );
    let need_sntp = {
        let mut guard = STATE.lock().unwrap();
        if let Some(ref mut s) = *guard {
            if !s.sntp_started {
                s.sntp_started = true;
                true
            } else {
                false
            }
        } else {
            false
        }
    };
    if need_sntp {
        unsafe {
            let server = c"pool.ntp.org";
            let mut cfg = sys::esp_sntp_config_t {
                smooth_sync: false,
                server_from_dhcp: false,
                wait_for_sync: false,
                start: true,
                sync_cb: Some(on_time_sync),
                renew_servers_after_new_IP: false,
                ip_event_to_renew: 0,
                index_of_first_server: 0,
                num_of_servers: 1,
                servers: [std::ptr::null(); 1],
            };
            cfg.servers[0] = server.as_ptr();
            let _ = sys::esp_netif_sntp_init(&cfg);
        }
    }
}

fn do_action(action: WifiAction, now: i64) {
    let ssid = saved_ssid();
    match action {
        WifiAction::Connect => unsafe {
            let _ = sys::esp_wifi_connect();
        },
        WifiAction::StartAp => {
            log::warn!(
                "wifi: could not join \"{ssid}\" in {ESPSIM_WIFI_JOIN_TIMEOUT_S} s: starting AP instead"
            );
            unsafe {
                wifi_ok(sys::esp_wifi_stop(), "stop STA");
            }
            if !start_ap() {
                if let Some(ref mut s) = *STATE.lock().unwrap() {
                    s.fallback = WifiFallback::start(ESPSIM_WIFI_JOIN_TIMEOUT_S, now);
                }
                unsafe {
                    let _ = sys::esp_wifi_stop();
                }
                if set_station(sys::wifi_mode_t_WIFI_MODE_STA) {
                    unsafe {
                        wifi_ok(sys::esp_wifi_start(), "restart STA");
                    }
                }
            }
        }
        WifiAction::StartTry => {
            log::info!("wifi: looking for \"{ssid}\" again");
            set_station(sys::wifi_mode_t_WIFI_MODE_APSTA);
        }
        WifiAction::EndTry => unsafe {
            wifi_ok(
                sys::esp_wifi_set_mode(sys::wifi_mode_t_WIFI_MODE_AP),
                "AP only",
            );
        },
        WifiAction::StopAp => {
            log::warn!("wifi: joined \"{ssid}\": AP off");
            unsafe {
                wifi_ok(
                    sys::esp_wifi_set_mode(sys::wifi_mode_t_WIFI_MODE_STA),
                    "STA only",
                );
            }
            if let Some(ref mut s) = *STATE.lock().unwrap() {
                s.ap_started = false;
            }
            crate::dns::stop();
        }
        WifiAction::Nothing => {}
    }
}

extern "C" fn on_wifi_event(
    _arg: *mut c_void,
    event_base: sys::esp_event_base_t,
    event_id: i32,
    event_data: *mut c_void,
) {
    let now = now_s();
    let is_wifi = unsafe { event_base == sys::WIFI_EVENT };
    let is_ip = unsafe { event_base == sys::IP_EVENT };
    let mut got_ip: Option<u32> = None;

    let action = {
        let mut guard = STATE.lock().unwrap();
        let Some(ref mut s) = *guard else {
            return;
        };
        let act = if is_wifi && event_id == sys::wifi_event_t_WIFI_EVENT_STA_START as i32 {
            if s.fallback.phase == WifiPhase::OwnAp {
                WifiAction::Nothing
            } else {
                WifiAction::Connect
            }
        } else if is_wifi && event_id == sys::wifi_event_t_WIFI_EVENT_STA_DISCONNECTED as i32 {
            s.fallback.disconnected(now)
        } else if is_ip && event_id == sys::ip_event_t_IP_EVENT_STA_GOT_IP as i32 {
            let act = s.fallback.got_ip();
            if s.fallback.phase == WifiPhase::Joined && !event_data.is_null() {
                let ev = unsafe { &*(event_data as *const sys::ip_event_got_ip_t) };
                got_ip = Some(ev.ip_info.ip.addr);
            }
            act
        } else if is_ip && event_id == sys::ip_event_t_IP_EVENT_STA_LOST_IP as i32 {
            s.fallback.lost_ip(now)
        } else {
            WifiAction::Nothing
        };
        s.sta_joined = s.fallback.phase == WifiPhase::Joined;
        act
    };

    if let Some(ip) = got_ip {
        on_got_ip(ip);
    }
    do_action(action, now);
}

extern "C" fn wifi_tick_cb(_arg: *mut c_void) {
    let now = now_s();
    let clients = phones_on_ap();
    let action = {
        let mut guard = STATE.lock().unwrap();
        let Some(ref mut s) = *guard else {
            return;
        };
        let act = s.fallback.tick(clients as i32, now);
        s.sta_joined = s.fallback.phase == WifiPhase::Joined;
        act
    };
    if action != WifiAction::Nothing {
        do_action(action, now);
    }
}

pub fn start() {
    unsafe {
        assert_eq!(sys::esp_netif_init(), sys::ESP_OK, "esp_netif_init");
        sys::esp_netif_create_default_wifi_sta();
        sys::esp_netif_create_default_wifi_ap();
        let cfg = sys::wifi_init_config_t {
            osi_funcs: &raw mut sys::g_wifi_osi_funcs,
            wpa_crypto_funcs: sys::g_wifi_default_wpa_crypto_funcs,
            static_rx_buf_num: sys::CONFIG_ESP_WIFI_STATIC_RX_BUFFER_NUM as i32,
            dynamic_rx_buf_num: sys::CONFIG_ESP_WIFI_DYNAMIC_RX_BUFFER_NUM as i32,
            tx_buf_type: sys::CONFIG_ESP_WIFI_TX_BUFFER_TYPE as i32,
            static_tx_buf_num: sys::WIFI_STATIC_TX_BUFFER_NUM as i32,
            dynamic_tx_buf_num: sys::CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER_NUM as i32,
            rx_mgmt_buf_type: sys::CONFIG_ESP_WIFI_DYNAMIC_RX_MGMT_BUF as i32,
            rx_mgmt_buf_num: sys::CONFIG_ESP_WIFI_RX_MGMT_BUF_NUM_DEF as i32,
            cache_tx_buf_num: 0,
            csi_enable: 0,
            ampdu_rx_enable: 1,
            ampdu_tx_enable: 1,
            amsdu_tx_enable: 0,
            nvs_enable: 0,
            nano_enable: 0,
            rx_ba_win: sys::CONFIG_ESP_WIFI_RX_BA_WIN as i32,
            wifi_task_core_id: 0,
            beacon_max_len: 752,
            mgmt_sbuf_num: 32,
            feature_caps: sys::WIFI_FEATURE_CAPS as u64,
            sta_disconnected_pm: false,
            espnow_max_encrypt_num: 7,
            tx_hetb_queue_num: 1,
            dump_hesigb_enable: false,
            magic: sys::WIFI_INIT_CONFIG_MAGIC as i32,
        };
        assert_eq!(sys::esp_wifi_init(&cfg), sys::ESP_OK, "esp_wifi_init");
        assert_eq!(
            sys::esp_wifi_set_storage(sys::wifi_storage_t_WIFI_STORAGE_RAM),
            sys::ESP_OK
        );
    }

    let Some((ssid, pass)) = crate::store::load_wifi() else {
        *STATE.lock().unwrap() = Some(WifiState {
            fallback: WifiFallback {
                phase: WifiPhase::OwnAp,
                since: now_s(),
                join_limit: ESPSIM_WIFI_JOIN_TIMEOUT_S,
            },
            ap_started: false,
            sta_joined: false,
            sntp_started: false,
            sta_ssid: String::new(),
            sta_cfg: unsafe { std::mem::zeroed() },
        });
        assert!(start_ap(), "could not start AP");
        return;
    };

    let mut sta_cfg = unsafe { std::mem::zeroed::<sys::wifi_config_t>() };
    let sb = ssid.as_bytes();
    let pb = pass.as_bytes();
    unsafe {
        sta_cfg.sta.ssid[..sb.len().min(32)].copy_from_slice(&sb[..sb.len().min(32)]);
        sta_cfg.sta.password[..pb.len().min(64)].copy_from_slice(&pb[..pb.len().min(64)]);
    }
    *STATE.lock().unwrap() = Some(WifiState {
        fallback: WifiFallback::start(ESPSIM_WIFI_JOIN_TIMEOUT_S, now_s()),
        ap_started: false,
        sta_joined: false,
        sntp_started: false,
        sta_ssid: ssid.clone(),
        sta_cfg,
    });
    set_station(sys::wifi_mode_t_WIFI_MODE_STA);
    log::info!("wifi: joining \"{ssid}\"");
    unsafe {
        let _ = sys::esp_event_handler_register(
            sys::WIFI_EVENT,
            sys::ESP_EVENT_ANY_ID,
            Some(on_wifi_event),
            std::ptr::null_mut(),
        );
        let _ = sys::esp_event_handler_register(
            sys::IP_EVENT,
            sys::ip_event_t_IP_EVENT_STA_GOT_IP as i32,
            Some(on_wifi_event),
            std::ptr::null_mut(),
        );
        let _ = sys::esp_event_handler_register(
            sys::IP_EVENT,
            sys::ip_event_t_IP_EVENT_STA_LOST_IP as i32,
            Some(on_wifi_event),
            std::ptr::null_mut(),
        );
        assert_eq!(sys::esp_wifi_start(), sys::ESP_OK, "esp_wifi_start");

        let args = sys::esp_timer_create_args_t {
            callback: Some(wifi_tick_cb),
            arg: std::ptr::null_mut(),
            dispatch_method: sys::esp_timer_dispatch_t_ESP_TIMER_TASK,
            name: c"wifi".as_ptr(),
            skip_unhandled_events: false,
        };
        let mut timer: sys::esp_timer_handle_t = std::ptr::null_mut();
        if sys::esp_timer_create(&args, &mut timer) == sys::ESP_OK {
            let _ = sys::esp_timer_start_periodic(timer, 1_000_000);
        }
    }
}
