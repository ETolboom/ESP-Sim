//! Keeps an advertising set on air: decides when to restart it.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

/// Seconds to wait after a wanted set is seen off before restarting it.
pub const ADV_WATCH_GRACE: i64 = 3;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdvWatch {
    off_since: i64,
    no_link: bool,
}

impl AdvWatch {
    pub const fn new() -> Self {
        Self {
            off_since: 0,
            no_link: false,
        }
    }

    /// Notify that an advertising set ended (`BLE_GAP_EVENT_ADV_COMPLETE`).
    ///
    /// Reason `0` means a central connected (wait for the connect event). Any
    /// non-zero reason (e.g. `BLE_HS_EPREEMPTED = 29`) means no link is coming,
    /// so restart immediately without waiting [`ADV_WATCH_GRACE`].
    pub fn ended(&mut self, reason: i32) -> bool {
        self.no_link = reason != 0;
        self.no_link
    }

    /// Check once a second whether to restart the advertising set now.
    pub fn due(&mut self, wanted: bool, active: bool, now: i64) -> bool {
        if !wanted || active {
            self.off_since = 0;
            if active {
                self.no_link = false;
            }
            return false;
        }
        if self.no_link {
            self.off_since = 0;
            return true;
        }
        if self.off_since == 0 {
            self.off_since = now;
            return false;
        }
        if now - self.off_since < ADV_WATCH_GRACE {
            return false;
        }
        self.off_since = 0;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertising_watch_lifecycle() {
        let mut w = AdvWatch::new();
        let mut t = 1000i64;

        for _ in 0..10 {
            assert!(!w.due(true, true, t));
            t += 1;
        }

        // Off while wanted: wait ADV_WATCH_GRACE seconds, then restart once.
        assert!(!w.due(true, false, t));
        assert!(!w.due(true, false, t + 1));
        assert!(!w.due(true, false, t + 2));
        assert!(w.due(true, false, t + 3));

        // Still off: wait again.
        assert!(!w.due(true, false, t + 4));
        assert!(!w.due(true, false, t + 6));
        assert!(w.due(true, false, t + 7));
        t += 20;

        // Link came up before grace ended.
        assert!(!w.due(true, false, t));
        assert!(!w.due(false, false, t + 1));
        for i in 2..10 {
            assert!(!w.due(false, false, t + i));
        }

        // Wanted again after link: fresh grace.
        t += 20;
        assert!(!w.due(true, false, t));
        assert!(!w.due(true, false, t + 2));
        assert!(w.due(true, false, t + 3));

        // Back on air in between resets the clock.
        t += 20;
        assert!(!w.due(true, false, t));
        assert!(!w.due(true, true, t + 2));
        assert!(!w.due(true, false, t + 3));
        assert!(!w.due(true, false, t + 5));
        assert!(w.due(true, false, t + 6));

        // Not wanted: never restarted.
        let mut q = AdvWatch::new();
        for i in 0..20 {
            assert!(!q.due(false, false, t + i));
        }

        // Preempted (reason 29): restart immediately until back on air.
        let mut p = AdvWatch::new();
        assert!(!p.due(true, true, t));
        assert!(p.ended(29));
        assert!(p.due(true, false, t + 1));
        assert!(p.due(true, false, t + 1));
        assert!(!p.due(true, true, t + 2));
        assert!(!p.due(true, false, t + 3));
        assert!(!p.due(true, false, t + 5));
        assert!(p.due(true, false, t + 6));

        // Normal connect (reason 0): wait grace.
        let mut c = AdvWatch::new();
        assert!(!c.ended(0));
        assert!(!c.due(true, false, t));
        assert!(!c.due(false, false, t + 1));

        // Preempted but not wanted: never started.
        let mut n = AdvWatch::new();
        assert!(n.ended(29));
        assert!(!n.due(false, false, t));
    }
}
