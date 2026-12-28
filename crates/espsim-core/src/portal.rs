//! The captive-portal request decision, as a pure function: no ESP-IDF, no
//! Wi-Fi, no allocations.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

/// What the HTTP server should do in response to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalAction {
    /// The Wi-Fi setup sheet at `/setup`.
    ServeSetup,
    /// `/` in AP mode before the sheet has been dismissed.
    RedirectSetup,
    /// `/hotspot-detect.html` before dismissal: the sheet.
    ProbeAppleHtml,
    /// Apple probes after dismissal: `"Success"`.
    ProbeAppleSuccess,
    /// `/generate_204`, `/gen_204` before dismissal: 302 to `/setup`.
    ProbeAndroidRedirect,
    /// Android probes after dismissal: 204, no body.
    ProbeAndroid204,
    /// `/connecttest.txt` after dismissal: `"Microsoft Connect Test"`.
    ProbeConnectTest,
    /// `/ncsi.txt` after dismissal: `"Microsoft NCSI"`.
    ProbeNcsi,
    /// Windows probes before dismissal: 302 to `/setup`.
    ProbeWindowsRedirect,
    /// `/fwlink/?...`: 302 to the sheet.
    ProbeFwlink,
    /// Anything else: the normal board pages.
    ServeApp,
}

impl PortalAction {
    /// A stable name, for logs and test failure messages.
    pub const fn name(self) -> &'static str {
        match self {
            Self::ServeSetup => "serve_setup",
            Self::RedirectSetup => "redirect_setup",
            Self::ProbeAppleHtml => "probe_apple_html",
            Self::ProbeAppleSuccess => "probe_apple_success",
            Self::ProbeAndroidRedirect => "probe_android_redirect",
            Self::ProbeAndroid204 => "probe_android_204",
            Self::ProbeConnectTest => "probe_connecttest",
            Self::ProbeNcsi => "probe_ncsi",
            Self::ProbeWindowsRedirect => "probe_windows_redirect",
            Self::ProbeFwlink => "probe_fwlink",
            Self::ServeApp => "serve_app",
        }
    }
}

/// True when `path` is exactly `want`, or `want` followed by a query/fragment.
fn path_is(path: &str, want: &str) -> bool {
    match path.strip_prefix(want) {
        Some(rest) => rest.is_empty() || rest.starts_with('?') || rest.starts_with('#'),
        None => false,
    }
}

/// True when `path` starts with `want` and `want` ends on a component boundary.
fn path_under(path: &str, want: &str) -> bool {
    match path.strip_prefix(want) {
        Some(rest) => {
            rest.is_empty()
                || rest.starts_with('/')
                || rest.starts_with('?')
                || rest.starts_with('#')
        }
        None => false,
    }
}

fn method_is_get(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET")
}

/// Decide how to answer an incoming HTTP request.
///
/// `path` is the raw request path (a query string is ignored). `method` is
/// matched case-insensitively; probes and `/setup` are GET only. `wifi_saved`
/// is `true` when the board has a saved network it is serving on;
/// `setup_cookie` is `true` when the `setup=done` cookie is present.
pub fn portal_decide(
    path: Option<&str>,
    method: Option<&str>,
    wifi_saved: bool,
    setup_cookie: bool,
) -> PortalAction {
    let path = path.unwrap_or("");
    let get = method.is_some_and(method_is_get);
    let no_portal = wifi_saved || setup_cookie;

    if get {
        if path_is(path, "/hotspot-detect.html") {
            return if no_portal {
                PortalAction::ProbeAppleSuccess
            } else {
                PortalAction::ProbeAppleHtml
            };
        }
        if path_is(path, "/library/test/success.html") {
            return PortalAction::ProbeAppleSuccess;
        }
        if path_is(path, "/generate_204") || path_is(path, "/gen_204") {
            return if no_portal {
                PortalAction::ProbeAndroid204
            } else {
                PortalAction::ProbeAndroidRedirect
            };
        }
        if path_is(path, "/connecttest.txt") {
            return if no_portal {
                PortalAction::ProbeConnectTest
            } else {
                PortalAction::ProbeWindowsRedirect
            };
        }
        if path_is(path, "/ncsi.txt") {
            return if no_portal {
                PortalAction::ProbeNcsi
            } else {
                PortalAction::ProbeWindowsRedirect
            };
        }
        if path_under(path, "/fwlink") {
            return if no_portal {
                PortalAction::ServeApp
            } else {
                PortalAction::ProbeFwlink
            };
        }
        if path_is(path, "/setup") {
            return PortalAction::ServeSetup;
        }
        if path_is(path, "/") {
            return if !wifi_saved && !setup_cookie {
                PortalAction::RedirectSetup
            } else {
                PortalAction::ServeApp
            };
        }
        return PortalAction::ServeApp;
    }

    PortalAction::ServeApp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn want(
        expected: PortalAction,
        path: Option<&str>,
        method: Option<&str>,
        wifi_saved: bool,
        setup_cookie: bool,
    ) {
        let got = portal_decide(path, method, wifi_saved, setup_cookie);
        assert_eq!(
            got,
            expected,
            "{:?} {:?} (wifi_saved={}, cookie={}): got {}, want {}",
            method,
            path,
            wifi_saved,
            setup_cookie,
            got.name(),
            expected.name()
        );
    }

    #[test]
    fn apple_probes() {
        want(
            PortalAction::ProbeAppleHtml,
            Some("/hotspot-detect.html"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ProbeAppleHtml,
            Some("/hotspot-detect.html?x=1"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ProbeAppleSuccess,
            Some("/hotspot-detect.html"),
            Some("GET"),
            true,
            false,
        );
        want(
            PortalAction::ProbeAppleSuccess,
            Some("/hotspot-detect.html"),
            Some("GET"),
            false,
            true,
        );
        want(
            PortalAction::ProbeAppleSuccess,
            Some("/hotspot-detect.html"),
            Some("GET"),
            true,
            true,
        );

        want(
            PortalAction::ProbeAppleSuccess,
            Some("/library/test/success.html"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ProbeAppleSuccess,
            Some("/library/test/success.html?cache=1"),
            Some("GET"),
            true,
            false,
        );
    }

    #[test]
    fn android_probes() {
        want(
            PortalAction::ProbeAndroidRedirect,
            Some("/generate_204"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ProbeAndroidRedirect,
            Some("/gen_204"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ProbeAndroid204,
            Some("/generate_204"),
            Some("GET"),
            true,
            false,
        );
        want(
            PortalAction::ProbeAndroid204,
            Some("/generate_204"),
            Some("GET"),
            false,
            true,
        );
        want(
            PortalAction::ProbeAndroid204,
            Some("/generate_204?ts=42"),
            Some("GET"),
            true,
            false,
        );
    }

    #[test]
    fn windows_probes() {
        want(
            PortalAction::ProbeWindowsRedirect,
            Some("/connecttest.txt"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ProbeWindowsRedirect,
            Some("/ncsi.txt"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ProbeConnectTest,
            Some("/connecttest.txt"),
            Some("GET"),
            true,
            false,
        );
        want(
            PortalAction::ProbeConnectTest,
            Some("/connecttest.txt"),
            Some("GET"),
            false,
            true,
        );
        want(
            PortalAction::ProbeNcsi,
            Some("/ncsi.txt"),
            Some("GET"),
            true,
            false,
        );
        want(
            PortalAction::ProbeNcsi,
            Some("/ncsi.txt"),
            Some("GET"),
            false,
            true,
        );

        want(
            PortalAction::ProbeFwlink,
            Some("/fwlink/"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ProbeFwlink,
            Some("/fwlink/?LinkId=123456"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/fwlink/?LinkId=123456"),
            Some("GET"),
            true,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/fwlink/?LinkId=123456"),
            Some("GET"),
            false,
            true,
        );
        want(
            PortalAction::ServeApp,
            Some("/fwlinker"),
            Some("GET"),
            false,
            false,
        );
    }

    #[test]
    fn root_and_cookie() {
        want(
            PortalAction::RedirectSetup,
            Some("/"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::RedirectSetup,
            Some("/?from=qr"),
            Some("GET"),
            false,
            false,
        );
        want(PortalAction::ServeApp, Some("/"), Some("GET"), false, true);
        want(PortalAction::ServeApp, Some("/"), Some("GET"), true, false);
        want(PortalAction::ServeApp, Some("/"), Some("GET"), true, true);
        want(
            PortalAction::ServeApp,
            Some("/"),
            Some("POST"),
            false,
            false,
        );
    }

    #[test]
    fn setup_sheet() {
        want(
            PortalAction::ServeSetup,
            Some("/setup"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ServeSetup,
            Some("/setup"),
            Some("GET"),
            false,
            true,
        );
        want(
            PortalAction::ServeSetup,
            Some("/setup"),
            Some("GET"),
            true,
            false,
        );
        want(
            PortalAction::ServeSetup,
            Some("/setup?x=1"),
            Some("GET"),
            false,
            false,
        );

        want(
            PortalAction::ServeApp,
            Some("/setup"),
            Some("HEAD"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/setup"),
            Some("POST"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/setup"),
            Some("POST"),
            false,
            true,
        );
        want(
            PortalAction::ServeApp,
            Some("/setup/wifi"),
            Some("POST"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/setup/wifi"),
            Some("POST"),
            false,
            true,
        );
        want(
            PortalAction::ServeApp,
            Some("/setup/dismiss"),
            Some("POST"),
            false,
            false,
        );
    }

    #[test]
    fn app_and_methods() {
        want(
            PortalAction::ServeApp,
            Some("/g7"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/pod"),
            Some("GET"),
            false,
            true,
        );
        want(
            PortalAction::ServeApp,
            Some("/settings"),
            Some("GET"),
            true,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/status"),
            Some("GET"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/new"),
            Some("POST"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/glucose"),
            Some("POST"),
            true,
            true,
        );
        want(PortalAction::ServeApp, Some(""), Some("GET"), false, false);

        want(
            PortalAction::ServeApp,
            Some("/generate_204"),
            Some("POST"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/hotspot-detect.html"),
            Some("POST"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/library/test/success.html"),
            Some("HEAD"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/"),
            Some("HEAD"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/connecttest.txt"),
            Some("HEAD"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/ncsi.txt"),
            Some("HEAD"),
            false,
            false,
        );
        want(
            PortalAction::ServeApp,
            Some("/fwlink/"),
            Some("HEAD"),
            false,
            false,
        );

        want(
            PortalAction::ProbeAppleHtml,
            Some("/hotspot-detect.html"),
            Some("get"),
            false,
            false,
        );
        want(
            PortalAction::ProbeAndroidRedirect,
            Some("/generate_204"),
            Some("get"),
            false,
            false,
        );
    }

    #[test]
    fn robustness_and_names() {
        want(PortalAction::ServeApp, Some("/"), None, false, false);
        want(PortalAction::ServeApp, None, Some("GET"), false, false);
        want(PortalAction::ServeApp, None, None, false, false);

        let all = [
            PortalAction::ServeSetup,
            PortalAction::RedirectSetup,
            PortalAction::ProbeAppleHtml,
            PortalAction::ProbeAppleSuccess,
            PortalAction::ProbeAndroidRedirect,
            PortalAction::ProbeAndroid204,
            PortalAction::ProbeConnectTest,
            PortalAction::ProbeNcsi,
            PortalAction::ProbeWindowsRedirect,
            PortalAction::ProbeFwlink,
            PortalAction::ServeApp,
        ];
        for (i, &action) in all.iter().enumerate() {
            let name = action.name();
            assert!(!name.is_empty());
            for &prev in &all[..i] {
                assert_ne!(name, prev.name());
            }
        }
        assert_eq!(PortalAction::ServeApp.name(), "serve_app");
    }
}
