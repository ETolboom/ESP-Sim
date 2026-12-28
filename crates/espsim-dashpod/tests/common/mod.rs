//! Fake radio and shared test harness for `espsim-dashpod` integration tests.
//! Ported from `test/host/host_io.{h,c}`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use espsim_dashpod::{
    DashAdv, DashEv, DashEvType, DashIo, DashPanelIo, DashShared, DashState, DashStateLock,
    DASH_WAIT_FOREVER,
};

#[derive(Default)]
pub struct HostState {
    pub saved: DashState,
    pub saves: usize,
    pub disconnects: usize,
    pub crashes: usize,
    pub adverts: usize,
    pub adv_has_id: bool,
    pub adv_has_pdm_id: bool,
    pub adv_type: u8,
    pub adv_id: [u8; 4],
    pub adv_pdm_id: [u8; 4],
    pub adv_fault: u8,
    pub adv_alerts: u8,
}

#[derive(Clone)]
pub struct HostEnd {
    queue: Arc<(Mutex<VecDeque<DashEv>>, Condvar)>,
    peer: Arc<Mutex<Option<HostEnd>>>,
    pub state: Arc<Mutex<HostState>>,
    clock_offset: Arc<AtomicI64>,
    planned_rng: Arc<Mutex<VecDeque<u8>>>,
    rng_seed: Arc<Mutex<u64>>,
}

impl Default for HostEnd {
    fn default() -> Self {
        Self::new()
    }
}

impl HostEnd {
    pub fn new() -> Self {
        Self {
            queue: Arc::new((Mutex::new(VecDeque::new()), Condvar::new())),
            peer: Arc::new(Mutex::new(None)),
            state: Arc::new(Mutex::new(HostState::default())),
            clock_offset: Arc::new(AtomicI64::new(0)),
            planned_rng: Arc::new(Mutex::new(VecDeque::new())),
            rng_seed: Arc::new(Mutex::new(0x1357_9bdf_2468_ace1)),
        }
    }

    pub fn link(a: &HostEnd, b: &HostEnd) {
        *a.peer.lock().unwrap() = Some(b.clone());
        *b.peer.lock().unwrap() = Some(a.clone());
        // Share clock offset between linked ends.
        let _ = (
            a.clock_offset.load(Ordering::Relaxed),
            b.clock_offset.load(Ordering::Relaxed),
        );
    }

    pub fn share_clock(a: &HostEnd, b: &mut HostEnd) {
        b.clock_offset = Arc::clone(&a.clock_offset);
    }

    pub fn advance_clock(&self, ms: i64) {
        self.clock_offset.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn push(&self, kind: DashEvType, data: &[u8]) {
        let (mu, cv) = &*self.queue;
        let mut q = mu.lock().unwrap();
        q.push_back(DashEv::packet(kind, data));
        cv.notify_all();
    }

    pub fn pop_all(&self) -> Vec<DashEv> {
        let (mu, _) = &*self.queue;
        let mut q = mu.lock().unwrap();
        q.drain(..).collect()
    }

    pub fn plan_random(&self, a: &[u8], b: &[u8]) {
        let mut p = self.planned_rng.lock().unwrap();
        p.clear();
        p.extend(a.iter().copied());
        p.extend(b.iter().copied());
    }

    pub fn now_ms_val(&self) -> i64 {
        let base = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        base + self.clock_offset.load(Ordering::SeqCst)
    }

    pub fn wait_for(&self, pred: impl Fn(&HostState) -> bool) -> bool {
        for _ in 0..200 {
            if pred(&self.state.lock().unwrap()) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }
}

impl DashPanelIo for HostEnd {
    fn disconnect(&mut self) {
        self.state.lock().unwrap().disconnects += 1;
        self.push(DashEvType::Disconnected, &[]);
    }

    fn advertise(&mut self, adv: &DashAdv) {
        let mut st = self.state.lock().unwrap();
        st.adverts += 1;
        st.adv_type = adv.pod_type;
        st.adv_has_id = adv.id.is_some();
        if let Some(id) = adv.id {
            st.adv_id = id;
        }
        st.adv_has_pdm_id = adv.pdm_id.is_some();
        if let Some(pdm) = adv.pdm_id {
            st.adv_pdm_id = pdm;
        }
        st.adv_fault = adv.fault;
        st.adv_alerts = adv.alerts;
    }

    fn now_ms(&self) -> i64 {
        self.now_ms_val()
    }

    fn save(&mut self, st: &DashState) {
        let mut s = self.state.lock().unwrap();
        s.saved = st.clone();
        s.saves += 1;
    }

    fn random(&mut self, out: &mut [u8]) {
        let mut planned = self.planned_rng.lock().unwrap();
        let mut seed = self.rng_seed.lock().unwrap();
        for b in out.iter_mut() {
            if let Some(v) = planned.pop_front() {
                *b = v;
            } else {
                let mut x = *seed;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *seed = x;
                *b = (x & 0xff) as u8;
            }
        }
    }
}

impl DashIo for HostEnd {
    fn next_event(&mut self, timeout_ms: u32) -> Option<DashEv> {
        let (mu, cv) = &*self.queue;
        let mut q = mu.lock().unwrap();
        if timeout_ms == DASH_WAIT_FOREVER {
            while q.is_empty() {
                q = cv.wait(q).unwrap();
            }
        } else if q.is_empty() {
            let (nq, _) = cv
                .wait_timeout(q, Duration::from_millis(u64::from(timeout_ms)))
                .unwrap();
            q = nq;
        }
        q.pop_front()
    }

    fn notify_cmd(&mut self, data: &[u8]) {
        if let Some(peer) = self.peer.lock().unwrap().as_ref() {
            peer.push(DashEvType::Cmd, data);
        }
    }

    fn notify_data(&mut self, data: &[u8]) {
        if let Some(peer) = self.peer.lock().unwrap().as_ref() {
            peer.push(DashEvType::Data, data);
        }
    }

    fn crash(&mut self) {
        self.state.lock().unwrap().crashes += 1;
    }
}

#[derive(Clone)]
pub struct MutexLock(pub Arc<Mutex<DashShared>>);

impl MutexLock {
    pub fn new(shared: DashShared) -> Self {
        Self(Arc::new(Mutex::new(shared)))
    }
}

impl DashStateLock for MutexLock {
    fn with_state<R>(&self, f: impl FnOnce(&mut DashShared) -> R) -> R {
        let mut guard = self.0.lock().unwrap();
        f(&mut guard)
    }
}

pub fn noop_conn(_: bool) {}
