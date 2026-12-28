//! The 72x40 SSD1306 status screen renderer: pure `no_std`, no allocations.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

pub const SCREEN_W: usize = 72;
pub const SCREEN_H: usize = 40;
pub const SCREEN_BYTES: usize = SCREEN_W * SCREEN_H / 8;
pub const SCREEN_PERIOD_MS: u32 = 3000;
pub const SCREEN_MAX_SIMS: usize = 2;

const LINE1_Y: i32 = 0;
const LINE2_Y: i32 = 9;
const RULE_Y: i32 = 19;
const LINE3_Y: i32 = 22;
const LINE4_Y: i32 = 31;
const HOLD_MS: u32 = 500;

/// The classic 5x7 font, printable ASCII (0x20..=0x7E): five columns per
/// character, top row in bit 0.
static FONT: [[u8; 5]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00], // ' '
    [0x00, 0x00, 0x5F, 0x00, 0x00], // '!'
    [0x00, 0x07, 0x00, 0x07, 0x00], // '"'
    [0x14, 0x7F, 0x14, 0x7F, 0x14], // '#'
    [0x24, 0x2A, 0x7F, 0x2A, 0x12], // '$'
    [0x23, 0x13, 0x08, 0x64, 0x62], // '%'
    [0x36, 0x49, 0x56, 0x20, 0x50], // '&'
    [0x00, 0x05, 0x03, 0x00, 0x00], // '\''
    [0x00, 0x1C, 0x22, 0x41, 0x00], // '('
    [0x00, 0x41, 0x22, 0x1C, 0x00], // ')'
    [0x2A, 0x1C, 0x7F, 0x1C, 0x2A], // '*'
    [0x08, 0x08, 0x3E, 0x08, 0x08], // '+'
    [0x00, 0x50, 0x30, 0x00, 0x00], // ','
    [0x08, 0x08, 0x08, 0x08, 0x08], // '-'
    [0x00, 0x60, 0x60, 0x00, 0x00], // '.'
    [0x20, 0x10, 0x08, 0x04, 0x02], // '/'
    [0x3E, 0x51, 0x49, 0x45, 0x3E], // '0'
    [0x00, 0x42, 0x7F, 0x40, 0x00], // '1'
    [0x42, 0x61, 0x51, 0x49, 0x46], // '2'
    [0x21, 0x41, 0x45, 0x4B, 0x31], // '3'
    [0x18, 0x14, 0x12, 0x7F, 0x10], // '4'
    [0x27, 0x45, 0x45, 0x45, 0x39], // '5'
    [0x3C, 0x4A, 0x49, 0x49, 0x30], // '6'
    [0x01, 0x71, 0x09, 0x05, 0x03], // '7'
    [0x36, 0x49, 0x49, 0x49, 0x36], // '8'
    [0x06, 0x49, 0x49, 0x29, 0x1E], // '9'
    [0x00, 0x36, 0x36, 0x00, 0x00], // ':'
    [0x00, 0x56, 0x36, 0x00, 0x00], // ';'
    [0x08, 0x14, 0x22, 0x41, 0x00], // '<'
    [0x14, 0x14, 0x14, 0x14, 0x14], // '='
    [0x00, 0x41, 0x22, 0x14, 0x08], // '>'
    [0x02, 0x01, 0x51, 0x09, 0x06], // '?'
    [0x32, 0x49, 0x79, 0x41, 0x3E], // '@'
    [0x7E, 0x11, 0x11, 0x11, 0x7E], // 'A'
    [0x7F, 0x49, 0x49, 0x49, 0x36], // 'B'
    [0x3E, 0x41, 0x41, 0x41, 0x22], // 'C'
    [0x7F, 0x41, 0x41, 0x22, 0x1C], // 'D'
    [0x7F, 0x49, 0x49, 0x49, 0x41], // 'E'
    [0x7F, 0x09, 0x09, 0x09, 0x01], // 'F'
    [0x3E, 0x41, 0x49, 0x49, 0x7A], // 'G'
    [0x7F, 0x08, 0x08, 0x08, 0x7F], // 'H'
    [0x00, 0x41, 0x7F, 0x41, 0x00], // 'I'
    [0x20, 0x40, 0x41, 0x3F, 0x01], // 'J'
    [0x7F, 0x08, 0x14, 0x22, 0x41], // 'K'
    [0x7F, 0x40, 0x40, 0x40, 0x40], // 'L'
    [0x7F, 0x02, 0x0C, 0x02, 0x7F], // 'M'
    [0x7F, 0x04, 0x08, 0x10, 0x7F], // 'N'
    [0x3E, 0x41, 0x41, 0x41, 0x3E], // 'O'
    [0x7F, 0x09, 0x09, 0x09, 0x06], // 'P'
    [0x3E, 0x41, 0x51, 0x21, 0x5E], // 'Q'
    [0x7F, 0x09, 0x19, 0x29, 0x46], // 'R'
    [0x46, 0x49, 0x49, 0x49, 0x31], // 'S'
    [0x01, 0x01, 0x7F, 0x01, 0x01], // 'T'
    [0x3F, 0x40, 0x40, 0x40, 0x3F], // 'U'
    [0x1F, 0x20, 0x40, 0x20, 0x1F], // 'V'
    [0x3F, 0x40, 0x38, 0x40, 0x3F], // 'W'
    [0x63, 0x14, 0x08, 0x14, 0x63], // 'X'
    [0x07, 0x08, 0x70, 0x08, 0x07], // 'Y'
    [0x61, 0x51, 0x49, 0x45, 0x43], // 'Z'
    [0x00, 0x7F, 0x41, 0x41, 0x00], // '['
    [0x02, 0x04, 0x08, 0x10, 0x20], // '\\'
    [0x00, 0x41, 0x41, 0x7F, 0x00], // ']'
    [0x04, 0x02, 0x01, 0x02, 0x04], // '^'
    [0x40, 0x40, 0x40, 0x40, 0x40], // '_'
    [0x00, 0x01, 0x02, 0x04, 0x00], // '`'
    [0x20, 0x54, 0x54, 0x54, 0x78], // 'a'
    [0x7F, 0x48, 0x44, 0x44, 0x38], // 'b'
    [0x38, 0x44, 0x44, 0x44, 0x20], // 'c'
    [0x38, 0x44, 0x44, 0x48, 0x7F], // 'd'
    [0x38, 0x54, 0x54, 0x54, 0x18], // 'e'
    [0x08, 0x7E, 0x09, 0x01, 0x02], // 'f'
    [0x0C, 0x52, 0x52, 0x52, 0x3E], // 'g'
    [0x7F, 0x08, 0x04, 0x04, 0x78], // 'h'
    [0x00, 0x44, 0x7D, 0x40, 0x00], // 'i'
    [0x20, 0x40, 0x44, 0x3D, 0x00], // 'j'
    [0x7F, 0x10, 0x28, 0x44, 0x00], // 'k'
    [0x00, 0x41, 0x7F, 0x40, 0x00], // 'l'
    [0x7C, 0x04, 0x18, 0x04, 0x78], // 'm'
    [0x7C, 0x08, 0x04, 0x04, 0x78], // 'n'
    [0x38, 0x44, 0x44, 0x44, 0x38], // 'o'
    [0x7C, 0x14, 0x14, 0x14, 0x08], // 'p'
    [0x08, 0x14, 0x14, 0x18, 0x7C], // 'q'
    [0x7C, 0x08, 0x04, 0x04, 0x08], // 'r'
    [0x48, 0x54, 0x54, 0x54, 0x20], // 's'
    [0x04, 0x3F, 0x44, 0x40, 0x20], // 't'
    [0x3C, 0x40, 0x40, 0x20, 0x7C], // 'u'
    [0x1C, 0x20, 0x40, 0x20, 0x1C], // 'v'
    [0x3C, 0x40, 0x30, 0x40, 0x3C], // 'w'
    [0x44, 0x28, 0x10, 0x28, 0x44], // 'x'
    [0x0C, 0x50, 0x50, 0x50, 0x3C], // 'y'
    [0x44, 0x64, 0x54, 0x4C, 0x44], // 'z'
    [0x00, 0x08, 0x36, 0x41, 0x00], // '{'
    [0x00, 0x00, 0x7F, 0x00, 0x00], // '|'
    [0x00, 0x41, 0x36, 0x08, 0x00], // '}'
    [0x02, 0x01, 0x02, 0x04, 0x02], // '~'
];

/// Fixed-capacity ASCII/UTF-8 text buffer suitable for `no_std`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for FixedStr<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FixedStr<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    pub fn set(&mut self, s: &str) {
        let b = s.as_bytes();
        let n = b.len().min(N);
        self.buf[..n].copy_from_slice(&b[..n]);
        self.len = n;
    }

    pub fn push_bytes(&mut self, b: &[u8]) {
        let avail = N.saturating_sub(self.len);
        let n = b.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SimStatus {
    pub name: FixedStr<12>,
    pub connected: bool,
    pub state: FixedStr<24>,
    pub code: FixedStr<8>,
    pub code_label: FixedStr<4>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScreenInfo {
    pub ssid: FixedStr<32>,
    pub ip: FixedStr<15>,
    pub n_sims: u8,
    pub sims: [SimStatus; SCREEN_MAX_SIMS],
}

fn pixel(fb: &mut [u8; SCREEN_BYTES], x: i32, y: i32) {
    if x >= 0 && x < SCREEN_W as i32 && y >= 0 && y < SCREEN_H as i32 {
        let xu = x as usize;
        let yu = y as usize;
        fb[(yu / 8) * SCREEN_W + xu] |= 1u8 << (yu % 8);
    }
}

/// Width in pixels of ASCII text in the 5x7 font (6 px pitch).
pub fn screen_text_width(s: &[u8]) -> usize {
    if s.is_empty() {
        0
    } else {
        s.len() * 6 - 1
    }
}

fn draw_text(fb: &mut [u8; SCREEN_BYTES], mut x: i32, y: i32, s: &[u8]) {
    for &c in s {
        let idx = if (0x20..=0x7E).contains(&c) {
            (c - 0x20) as usize
        } else {
            (b'?' - 0x20) as usize
        };
        let glyph = &FONT[idx];
        for (col, &bits) in glyph.iter().enumerate() {
            for row in 0..7 {
                if (bits & (1u8 << row)) != 0 {
                    pixel(fb, x + col as i32, y + row);
                }
            }
        }
        x += 6;
    }
}

fn draw_line(fb: &mut [u8; SCREEN_BYTES], y: i32, s: &[u8], t: u32) {
    let over = screen_text_width(s) as i32 - SCREEN_W as i32;
    let x = if over > 0 {
        let span = SCREEN_PERIOD_MS - 2 * HOLD_MS;
        let into = if t < HOLD_MS {
            0
        } else if t - HOLD_MS > span {
            span
        } else {
            t - HOLD_MS
        };
        -((over as u32 * into / span) as i32)
    } else {
        0
    };
    draw_text(fb, x, y, s);
}

/// Render the page-major SSD1306 framebuffer for timestamp `ms`.
pub fn screen_render(fb: &mut [u8; SCREEN_BYTES], info: &ScreenInfo, ms: u32) {
    fb.fill(0);
    let turn = ms / SCREEN_PERIOD_MS;
    let t = ms % SCREEN_PERIOD_MS;

    // Line 1: network name alternating with IP address.
    let net: &[u8] = if info.ssid.is_empty() {
        b"no Wi-Fi"
    } else if turn.is_multiple_of(2) {
        info.ssid.as_bytes()
    } else if !info.ip.is_empty() {
        info.ip.as_bytes()
    } else {
        b"joining..."
    };
    draw_line(fb, LINE1_Y, net, t);

    // Line 2: running simulator names joined with '+'.
    let count = usize::from(info.n_sims).min(SCREEN_MAX_SIMS);
    if count == 0 {
        draw_line(fb, LINE2_Y, b"starting", t);
    } else {
        let mut names = FixedStr::<26>::new();
        for (i, sim) in info.sims.iter().take(count).enumerate() {
            if i > 0 {
                names.push_bytes(b"+");
            }
            names.push_bytes(sim.name.as_bytes());
        }
        draw_line(fb, LINE2_Y, names.as_bytes(), t);
    }

    // Dotted horizontal rule.
    let mut rx = 0i32;
    while rx < SCREEN_W as i32 {
        pixel(fb, rx, RULE_Y);
        rx += 2;
    }

    // Lines 3-4: each simulator in turn.
    if count > 0 {
        let s = &info.sims[(turn as usize) % count];
        let mut head = FixedStr::<32>::new();
        head.push_bytes(s.name.as_bytes());
        head.push_bytes(b" ");
        if !s.code.is_empty() && !s.connected {
            let label = if s.code_label.is_empty() {
                b"code"
            } else {
                s.code_label.as_bytes()
            };
            head.push_bytes(label);
            head.push_bytes(b" ");
            head.push_bytes(s.code.as_bytes());
        } else {
            head.push_bytes(if s.connected { b"conn" } else { b"adv" });
        }
        draw_line(fb, LINE3_Y, head.as_bytes(), t);
        draw_line(fb, LINE4_Y, s.state.as_bytes(), t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn px(fb: &[u8; SCREEN_BYTES], x: usize, y: usize) -> bool {
        ((fb[(y / 8) * SCREEN_W + x] >> (y % 8)) & 1) != 0
    }

    fn lit(fb: &[u8; SCREEN_BYTES], y0: usize, y1: usize) -> usize {
        let mut n = 0;
        for y in y0..=y1 {
            for x in 0..SCREEN_W {
                if px(fb, x, y) {
                    n += 1;
                }
            }
        }
        n
    }

    fn left(fb: &[u8; SCREEN_BYTES], y0: usize, y1: usize) -> Option<usize> {
        for x in 0..SCREEN_W {
            for y in y0..=y1 {
                if px(fb, x, y) {
                    return Some(x);
                }
            }
        }
        None
    }

    fn same(a: &[u8; SCREEN_BYTES], b: &[u8; SCREEN_BYTES], y0: usize, y1: usize) -> bool {
        for y in y0..=y1 {
            for x in 0..SCREEN_W {
                if px(a, x, y) != px(b, x, y) {
                    return false;
                }
            }
        }
        true
    }

    #[test]
    fn screen_rendering_and_scrolling() {
        let mut a = [0u8; SCREEN_BYTES];
        let mut b = [0u8; SCREEN_BYTES];
        let mut info = ScreenInfo::default();
        info.ssid.set("LabNet");
        info.ip.set("192.168.4.1");
        info.n_sims = 2;
        info.sims[0].name.set("DASH");
        info.sims[0].connected = true;
        info.sims[0].state.set("120.50U left");
        info.sims[1].name.set("G7");
        info.sims[1].state.set("142 mg/dL");

        assert_eq!(screen_text_width(b""), 0);
        assert_eq!(screen_text_width(b"A"), 5);
        assert_eq!(screen_text_width(b"192.168.4.1"), 65);

        // First turn: network name and pump.
        screen_render(&mut a, &info, 0);
        assert!(
            lit(&a, 0, 7) > 0 && lit(&a, 9, 16) > 0 && lit(&a, 22, 29) > 0 && lit(&a, 31, 37) > 0
        );
        assert!(px(&a, 0, 19) && !px(&a, 1, 19) && px(&a, 2, 19));
        assert_eq!(lit(&a, 8, 8), 0);
        assert_eq!(lit(&a, 38, 39), 0);

        // Second turn: IP address and CGM; line 2 unchanged.
        screen_render(&mut b, &info, SCREEN_PERIOD_MS);
        assert!(!same(&a, &b, 0, 7));
        assert!(same(&a, &b, 9, 16));
        assert!(!same(&a, &b, 22, 37));

        // Third turn: back to first.
        screen_render(&mut b, &info, 2 * SCREEN_PERIOD_MS);
        assert!(same(&a, &b, 0, SCREEN_H - 1));

        // Long SSID holds, scrolls, then holds at end.
        info.ssid.set("ESP-Sim-Pod-53CD");
        screen_render(&mut a, &info, 0);
        screen_render(&mut b, &info, 400);
        assert!(same(&a, &b, 0, 7));
        assert_eq!(left(&a, 0, 7), Some(0));
        screen_render(&mut b, &info, 1500);
        assert!(!same(&a, &b, 0, 7));
        screen_render(&mut a, &info, 2600);
        screen_render(&mut b, &info, 2999);
        assert!(same(&a, &b, 0, 7));
        assert!(lit(&b, 0, 7) > 0);
        let mut right = 0;
        for x in 0..SCREEN_W {
            for y in 0..8 {
                if px(&b, x, y) {
                    right = x;
                }
            }
        }
        assert!(right >= SCREEN_W - 2);

        // Pairing code replaces connection status when disconnected.
        info.ssid.set("LabNet");
        screen_render(&mut a, &info, SCREEN_PERIOD_MS);
        info.sims[1].code.set("4F");
        info.sims[1].code_label.set("tx");
        screen_render(&mut b, &info, SCREEN_PERIOD_MS);
        assert!(!same(&a, &b, 22, 29));
        assert!(same(&a, &b, 31, 37));
        info.sims[1].connected = true;
        screen_render(&mut b, &info, SCREEN_PERIOD_MS);
        info.sims[1].code.clear();
        screen_render(&mut a, &info, SCREEN_PERIOD_MS);
        assert!(same(&a, &b, 22, 29));
        info.sims[1].connected = false;

        // G6 transmitter ID fits without scrolling.
        info.sims[1].name.set("G6");
        info.sims[1].code.set("81AB7Q");
        info.sims[1].code_label.set("tx");
        assert!(screen_text_width(b"G6 tx 81AB7Q") <= SCREEN_W);
        screen_render(&mut a, &info, SCREEN_PERIOD_MS + 100);
        screen_render(&mut b, &info, 2 * SCREEN_PERIOD_MS - 1);
        assert!(same(&a, &b, 22, 37));

        // Air PIN scrolls.
        info.sims[1].name.set("Air");
        info.sims[1].code.set("123456");
        info.sims[1].code_label.set("pin");
        assert!(screen_text_width(b"Air pin 123456") > SCREEN_W);
        screen_render(&mut a, &info, SCREEN_PERIOD_MS + 100);
        screen_render(&mut b, &info, 2 * SCREEN_PERIOD_MS - 1);
        assert_eq!(left(&a, 22, 29), Some(0));
        assert!(!same(&a, &b, 22, 29));
        assert!(same(&a, &b, 31, 37));

        // Single simulator stays put.
        info.n_sims = 1;
        screen_render(&mut a, &info, 0);
        screen_render(&mut b, &info, SCREEN_PERIOD_MS);
        assert!(same(&a, &b, 22, 37));

        // Empty state.
        let empty = ScreenInfo::default();
        screen_render(&mut a, &empty, 0);
        assert!(lit(&a, 0, 16) > 0 && lit(&a, 22, 37) == 0);
    }
}
