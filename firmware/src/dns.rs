//! Captive-portal UDP DNS responder (port 53), started and stopped with the SoftAP.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use espsim_core::dns_answer::dns_build_reply;

static RUNNING: AtomicBool = AtomicBool::new(false);
static HANDLE: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

pub fn start() {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let spawned = thread::Builder::new()
        .name("dns".into())
        .stack_size(4096)
        .spawn(|| {
            let mut query = [0u8; 512];
            let mut reply = [0u8; 768];
            let mut sock: Option<UdpSocket> = None;

            while RUNNING.load(Ordering::SeqCst) {
                if sock.is_none() {
                    match UdpSocket::bind("0.0.0.0:53") {
                        Ok(s) => {
                            let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                            log::info!("dns: answering every name with 192.168.4.1");
                            sock = Some(s);
                        }
                        Err(e) => {
                            log::warn!("dns: cannot bind UDP port 53: {e}");
                            thread::sleep(Duration::from_secs(1));
                            continue;
                        }
                    }
                }
                let s = sock.as_ref().unwrap();
                match s.recv_from(&mut query) {
                    Ok((len, from)) => {
                        if let Some(reply_len) = dns_build_reply(&query[..len], &mut reply) {
                            let _ = s.send_to(&reply[..reply_len], from);
                        }
                    }
                    Err(e) => {
                        let k = e.kind();
                        if k != std::io::ErrorKind::WouldBlock
                            && k != std::io::ErrorKind::TimedOut
                        {
                            thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            }
        });

    match spawned {
        Ok(h) => {
            *HANDLE.lock().unwrap() = Some(h);
        }
        Err(e) => {
            RUNNING.store(false, Ordering::SeqCst);
            log::error!("dns: cannot start thread: {e}");
        }
    }
}

pub fn stop() {
    if !RUNNING.swap(false, Ordering::SeqCst) {
        return;
    }
    if let Some(h) = HANDLE.lock().unwrap().take() {
        let _ = h.join();
    }
}
