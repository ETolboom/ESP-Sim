//! State machine for falling back from a saved Wi-Fi network to the board's
//! own access point, and retrying when no phone is connected to the AP.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

pub const WIFI_RETRY_EVERY_S: i64 = 120;
pub const WIFI_RETRY_LIMIT_S: i64 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiPhase {
    /// Station alone, attempting to join.
    Joining,
    /// Station alone, connected with an IP address.
    Joined,
    /// Access point alone.
    OwnAp,
    /// Access point running alongside one station retry attempt.
    Retry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiAction {
    Nothing,
    /// Try the saved network again.
    Connect,
    /// Station off, access point on.
    StartAp,
    /// Station on beside the access point.
    StartTry,
    /// Station off, access point stays.
    EndTry,
    /// Joined: access point off, station stays.
    StopAp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiFallback {
    pub phase: WifiPhase,
    pub since: i64,
    pub join_limit: i64,
}

impl WifiFallback {
    pub const fn start(join_limit: i64, now: i64) -> Self {
        Self {
            phase: WifiPhase::Joining,
            since: now,
            join_limit,
        }
    }

    fn enter(&mut self, phase: WifiPhase, now: i64, action: WifiAction) -> WifiAction {
        self.phase = phase;
        self.since = now;
        action
    }

    pub fn disconnected(&mut self, now: i64) -> WifiAction {
        match self.phase {
            WifiPhase::Joined => self.enter(WifiPhase::Joining, now, WifiAction::Connect),
            WifiPhase::Joining => WifiAction::Connect,
            WifiPhase::Retry => self.enter(WifiPhase::OwnAp, now, WifiAction::EndTry),
            WifiPhase::OwnAp => WifiAction::Nothing,
        }
    }

    pub fn got_ip(&mut self) -> WifiAction {
        match self.phase {
            WifiPhase::Joining => {
                self.phase = WifiPhase::Joined;
                WifiAction::Nothing
            }
            WifiPhase::Retry => {
                self.phase = WifiPhase::Joined;
                WifiAction::StopAp
            }
            WifiPhase::Joined | WifiPhase::OwnAp => WifiAction::Nothing,
        }
    }

    pub fn lost_ip(&mut self, now: i64) -> WifiAction {
        if self.phase == WifiPhase::Joined {
            self.enter(WifiPhase::Joining, now, WifiAction::Nothing);
        }
        WifiAction::Nothing
    }

    /// Call once a second with the number of clients currently on the AP.
    pub fn tick(&mut self, phones: i32, now: i64) -> WifiAction {
        match self.phase {
            WifiPhase::Joining => {
                if now - self.since >= self.join_limit {
                    return self.enter(WifiPhase::OwnAp, now, WifiAction::StartAp);
                }
            }
            WifiPhase::OwnAp => {
                if phones > 0 {
                    self.since = now;
                } else if now - self.since >= WIFI_RETRY_EVERY_S {
                    return self.enter(WifiPhase::Retry, now, WifiAction::StartTry);
                }
            }
            WifiPhase::Retry => {
                if phones > 0 || now - self.since >= WIFI_RETRY_LIMIT_S {
                    return self.enter(WifiPhase::OwnAp, now, WifiAction::EndTry);
                }
            }
            WifiPhase::Joined => {}
        }
        WifiAction::Nothing
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: i64 = 60;

    fn quiet(w: &mut WifiFallback, phones: i32, from: i64, to: i64) {
        for t in (from + 1)..=to {
            assert_eq!(w.tick(phones, t), WifiAction::Nothing);
        }
    }

    fn on_own_ap() -> WifiFallback {
        let mut w = WifiFallback::start(LIMIT, 0);
        assert_eq!(w.tick(0, LIMIT), WifiAction::StartAp);
        assert_eq!(w.phase, WifiPhase::OwnAp);
        w
    }

    #[test]
    fn joins() {
        let mut w = WifiFallback::start(LIMIT, 100);
        quiet(&mut w, 0, 100, 104);
        assert_eq!(w.disconnected(104), WifiAction::Connect);
        assert_eq!(w.got_ip(), WifiAction::Nothing);
        assert_eq!(w.phase, WifiPhase::Joined);
        quiet(&mut w, 0, 104, 10_000);
        assert_eq!(w.got_ip(), WifiAction::Nothing);
        assert_eq!(w.phase, WifiPhase::Joined);
    }

    #[test]
    fn network_missing() {
        let mut w = WifiFallback::start(LIMIT, 0);
        for t in 1..LIMIT {
            if t % 3 == 0 {
                assert_eq!(w.disconnected(t), WifiAction::Connect);
            }
            assert_eq!(w.tick(0, t), WifiAction::Nothing);
        }
        assert_eq!(w.tick(0, LIMIT), WifiAction::StartAp);
        assert_eq!(w.disconnected(LIMIT), WifiAction::Nothing);
        assert_eq!(w.got_ip(), WifiAction::Nothing);
        assert_eq!(w.phase, WifiPhase::OwnAp);
    }

    #[test]
    fn no_address() {
        let mut w = WifiFallback::start(LIMIT, 0);
        quiet(&mut w, 0, 0, LIMIT - 1);
        assert_eq!(w.tick(0, LIMIT), WifiAction::StartAp);
    }

    #[test]
    fn network_lost_later() {
        let mut w = WifiFallback::start(LIMIT, 0);
        w.got_ip();
        assert_eq!(w.disconnected(1000), WifiAction::Connect);
        quiet(&mut w, 0, 1000, 1000 + LIMIT - 1);
        assert_eq!(w.got_ip(), WifiAction::Nothing);
        quiet(&mut w, 0, 1000 + LIMIT, 2000);

        assert_eq!(w.disconnected(2000), WifiAction::Connect);
        assert_eq!(w.disconnected(2030), WifiAction::Connect);
        quiet(&mut w, 0, 2030, 2000 + LIMIT - 1);
        assert_eq!(w.tick(0, 2000 + LIMIT), WifiAction::StartAp);

        let mut w = WifiFallback::start(LIMIT, 0);
        w.got_ip();
        assert_eq!(w.lost_ip(500), WifiAction::Nothing);
        quiet(&mut w, 0, 500, 500 + LIMIT - 1);
        assert_eq!(w.tick(0, 500 + LIMIT), WifiAction::StartAp);
        assert_eq!(w.lost_ip(700), WifiAction::Nothing);
        assert_eq!(w.phase, WifiPhase::OwnAp);
    }

    #[test]
    fn retries() {
        let mut w = on_own_ap();
        let mut t = LIMIT;
        for _ in 0..3 {
            quiet(&mut w, 0, t, t + WIFI_RETRY_EVERY_S - 1);
            t += WIFI_RETRY_EVERY_S;
            assert_eq!(w.tick(0, t), WifiAction::StartTry);
            t += 3;
            assert_eq!(w.disconnected(t), WifiAction::EndTry);
            assert_eq!(w.disconnected(t), WifiAction::Nothing);
            assert_eq!(w.phase, WifiPhase::OwnAp);
        }
        t += WIFI_RETRY_EVERY_S;
        assert_eq!(w.tick(0, t), WifiAction::StartTry);
        quiet(&mut w, 0, t, t + WIFI_RETRY_LIMIT_S - 1);
        t += WIFI_RETRY_LIMIT_S;
        assert_eq!(w.tick(0, t), WifiAction::EndTry);

        t += WIFI_RETRY_EVERY_S;
        assert_eq!(w.tick(0, t), WifiAction::StartTry);
        assert_eq!(w.got_ip(), WifiAction::StopAp);
        assert_eq!(w.phase, WifiPhase::Joined);
        quiet(&mut w, 0, t, t + 1000);
    }

    #[test]
    fn phone_keeps_the_access_point() {
        let mut w = on_own_ap();
        let mut t = LIMIT + 5000;
        quiet(&mut w, 1, LIMIT, t);
        quiet(&mut w, 0, t, t + WIFI_RETRY_EVERY_S - 1);
        t += WIFI_RETRY_EVERY_S;
        assert_eq!(w.tick(0, t), WifiAction::StartTry);
        assert_eq!(w.tick(1, t + 1), WifiAction::EndTry);
        quiet(&mut w, 1, t + 1, t + 1000);
    }
}
