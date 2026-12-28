//! Link layer over the pod's command and data BLE characteristics.
//!
//! Preserves exact packet layouts for both DASH (20-byte RTS/CTS fragments)
//! and Omnipod 5 (244-byte fragments, no RTS/CTS).
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

use espsim_crypto::crc32;

#[cfg(feature = "o5")]
use crate::DASH_O5_PACKET;
use crate::{DashEvType, DashIo, DashMsg, DASH_MSG_MAX, DASH_PKT_MAX, DASH_WAIT_FOREVER};

const CMD_RTS: u8 = 0;
const CMD_CTS: u8 = 1;
const CMD_SUCCESS: u8 = 4;
const CMD_FAIL: u8 = 5;

const PACKET_WAIT_MS: u32 = 10_000;

#[cfg(feature = "o5")]
const O5_FIRST_HEADER: usize = 7;
#[cfg(feature = "o5")]
const O5_FIRST_HEADER_MID: usize = 2;
#[cfg(feature = "o5")]
const O5_LAST_HEADER: usize = 6;
#[cfg(feature = "o5")]
const O5_MAX_FRAGMENTS: u8 = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DashLinkStatus {
    Ok,
    Timeout,
    Reconnect,
    Stop,
    Error,
}

fn wait_packet(
    io: &mut dyn DashIo,
    on_conn: &mut dyn FnMut(bool),
    want: DashEvType,
    timeout_ms: u32,
) -> (DashLinkStatus, Vec<u8>) {
    let deadline = if timeout_ms == DASH_WAIT_FOREVER {
        None
    } else {
        Some(io.now_ms() + i64::from(timeout_ms))
    };
    loop {
        let wait = match deadline {
            None => DASH_WAIT_FOREVER,
            Some(dl) => {
                let left = dl - io.now_ms();
                if left <= 0 {
                    return (DashLinkStatus::Timeout, Vec::new());
                }
                left as u32
            }
        };
        let Some(ev) = io.next_event(wait) else {
            continue;
        };
        match ev.kind {
            DashEvType::Connected => {
                on_conn(true);
                io.log('I', "phone connected");
                return (DashLinkStatus::Reconnect, Vec::new());
            }
            DashEvType::Disconnected => {
                on_conn(false);
                io.log('I', "phone disconnected");
                continue;
            }
            DashEvType::Stop => {
                return (DashLinkStatus::Stop, Vec::new());
            }
            other if other == want => {
                return (DashLinkStatus::Ok, ev.data);
            }
            _ => continue,
        }
    }
}

pub fn dash_link_read_cmd(
    io: &mut dyn DashIo,
    on_conn: &mut dyn FnMut(bool),
    timeout_ms: u32,
) -> (DashLinkStatus, Vec<u8>) {
    wait_packet(io, on_conn, DashEvType::Cmd, timeout_ms)
}

fn expect_cmd(
    io: &mut dyn DashIo,
    on_conn: &mut dyn FnMut(bool),
    want: u8,
) -> DashLinkStatus {
    let (r, pkt) = wait_packet(io, on_conn, DashEvType::Cmd, PACKET_WAIT_MS);
    if r != DashLinkStatus::Ok {
        return if r == DashLinkStatus::Timeout {
            DashLinkStatus::Error
        } else {
            r
        };
    }
    if pkt.first().copied() != Some(want) {
        return DashLinkStatus::Error;
    }
    DashLinkStatus::Ok
}

fn read_data(
    io: &mut dyn DashIo,
    on_conn: &mut dyn FnMut(bool),
    min_len: usize,
) -> (DashLinkStatus, Vec<u8>) {
    let (r, pkt) = wait_packet(io, on_conn, DashEvType::Data, PACKET_WAIT_MS);
    if r == DashLinkStatus::Timeout {
        return (DashLinkStatus::Error, Vec::new());
    }
    if r == DashLinkStatus::Ok && pkt.len() < min_len {
        return (DashLinkStatus::Error, Vec::new());
    }
    (r, pkt)
}

fn read_after_rts(
    io: &mut dyn DashIo,
    on_conn: &mut dyn FnMut(bool),
) -> (DashLinkStatus, Vec<u8>, [u8; 4]) {
    let mut buf = Vec::new();
    let mut checksum = [0u8; 4];
    let mut one_extra = false;

    io.notify_cmd(&[CMD_CTS]);
    let (r, pkt) = read_data(io, on_conn, 7);
    if r != DashLinkStatus::Ok {
        return (r, buf, checksum);
    }
    let fragments = usize::from(pkt[1]);
    if fragments == 0 {
        checksum.copy_from_slice(&pkt[2..6]);
        let want = usize::from(pkt[6]);
        let end = if want > 13 {
            one_extra = true;
            20
        } else {
            want + 7
        };
        if pkt.len() < end {
            return (DashLinkStatus::Error, buf, checksum);
        }
        buf.extend_from_slice(&pkt[7..end]);
    } else {
        if pkt.len() < 20 {
            return (DashLinkStatus::Error, buf, checksum);
        }
        buf.extend_from_slice(&pkt[2..20]);
    }

    for _ in 1..fragments {
        let (r, pkt) = read_data(io, on_conn, 20);
        if r != DashLinkStatus::Ok {
            return (r, buf, checksum);
        }
        if buf.len() + 19 > DASH_MSG_MAX + 16 {
            return (DashLinkStatus::Error, buf, checksum);
        }
        buf.extend_from_slice(&pkt[1..20]);
    }

    if fragments != 0 {
        let (r, pkt) = read_data(io, on_conn, 6);
        if r != DashLinkStatus::Ok {
            return (r, buf, checksum);
        }
        let mut want = usize::from(pkt[1]);
        if want > 14 {
            one_extra = true;
            want = 14;
        }
        checksum.copy_from_slice(&pkt[2..6]);
        if pkt.len() < want + 6 {
            return (DashLinkStatus::Error, buf, checksum);
        }
        buf.extend_from_slice(&pkt[6..6 + want]);
    }

    if one_extra {
        let (r, pkt) = read_data(io, on_conn, 2);
        if r != DashLinkStatus::Ok {
            return (r, buf, checksum);
        }
        let want = usize::from(pkt[1]);
        if pkt.len() < want + 2 || buf.len() + want > DASH_MSG_MAX + 16 {
            return (DashLinkStatus::Error, buf, checksum);
        }
        buf.extend_from_slice(&pkt[2..2 + want]);
    }

    (DashLinkStatus::Ok, buf, checksum)
}

#[cfg(feature = "o5")]
fn o5_join(
    io: &mut dyn DashIo,
    on_conn: &mut dyn FnMut(bool),
    first: &[u8],
) -> (DashLinkStatus, Vec<u8>, [u8; 4]) {
    let mut buf = Vec::new();
    let mut crc = [0u8; 4];
    let mut one_extra = false;

    if first.len() < O5_FIRST_HEADER || first[0] != 0 || first[1] > O5_MAX_FRAGMENTS {
        return (DashLinkStatus::Error, buf, crc);
    }
    let full = usize::from(first[1]);
    if full == 0 {
        let rest = usize::from(first[6]);
        let end = (rest + O5_FIRST_HEADER).min(first.len());
        crc.copy_from_slice(&first[2..6]);
        buf.extend_from_slice(&first[O5_FIRST_HEADER..end]);
        one_extra = rest + O5_FIRST_HEADER > end;
    } else {
        if first.len() < DASH_O5_PACKET {
            return (DashLinkStatus::Error, buf, crc);
        }
        buf.extend_from_slice(&first[O5_FIRST_HEADER_MID..DASH_O5_PACKET]);
    }

    for i in 1..=full {
        let (r, pkt) = read_data(io, on_conn, 3);
        if r != DashLinkStatus::Ok {
            return (r, buf, crc);
        }
        if usize::from(pkt[0]) != i {
            return (DashLinkStatus::Error, buf, crc);
        }
        if i < full {
            if pkt.len() < DASH_O5_PACKET || buf.len() + DASH_O5_PACKET - 1 > DASH_MSG_MAX + 16 {
                return (DashLinkStatus::Error, buf, crc);
            }
            buf.extend_from_slice(&pkt[1..DASH_O5_PACKET]);
        } else {
            if pkt.len() < O5_LAST_HEADER {
                return (DashLinkStatus::Error, buf, crc);
            }
            let rest = usize::from(pkt[1]);
            let end = (rest + O5_LAST_HEADER).min(pkt.len());
            crc.copy_from_slice(&pkt[2..6]);
            if buf.len() + end - O5_LAST_HEADER > DASH_MSG_MAX + 16 {
                return (DashLinkStatus::Error, buf, crc);
            }
            buf.extend_from_slice(&pkt[O5_LAST_HEADER..end]);
            one_extra = rest + O5_LAST_HEADER > end;
        }
    }

    if one_extra {
        let (r, pkt) = read_data(io, on_conn, 2);
        if r != DashLinkStatus::Ok {
            return (r, buf, crc);
        }
        let size = usize::from(pkt[1]);
        if usize::from(pkt[0]) != full + 1
            || pkt.len() < 2 + size
            || buf.len() + size > DASH_MSG_MAX + 16
        {
            return (DashLinkStatus::Error, buf, crc);
        }
        buf.extend_from_slice(&pkt[2..2 + size]);
    }

    (DashLinkStatus::Ok, buf, crc)
}

#[cfg(feature = "o5")]
fn o5_read_msg(
    io: &mut dyn DashIo,
    on_conn: &mut dyn FnMut(bool),
    timeout_ms: u32,
) -> (DashLinkStatus, Option<DashMsg>) {
    let deadline = if timeout_ms == DASH_WAIT_FOREVER {
        None
    } else {
        Some(io.now_ms() + i64::from(timeout_ms))
    };
    loop {
        let wait = match deadline {
            None => DASH_WAIT_FOREVER,
            Some(dl) => {
                let left = dl - io.now_ms();
                if left <= 0 {
                    return (DashLinkStatus::Timeout, None);
                }
                left as u32
            }
        };
        let (r, first) = wait_packet(io, on_conn, DashEvType::Data, wait);
        if r != DashLinkStatus::Ok {
            return (r, None);
        }
        if first.first().copied() != Some(0) {
            continue;
        }
        let (r, buf, crc) = o5_join(io, on_conn, &first);
        if r == DashLinkStatus::Error {
            io.notify_cmd(&[CMD_FAIL]);
            continue;
        }
        if r != DashLinkStatus::Ok {
            return (r, None);
        }
        let want = u32::from_be_bytes(crc);
        if crc32(&buf) != want {
            io.notify_cmd(&[CMD_FAIL]);
            continue;
        }
        io.notify_cmd(&[CMD_SUCCESS]);
        if let Some(m) = DashMsg::unmarshal(&buf) {
            return (DashLinkStatus::Ok, Some(m));
        }
    }
}

/// OmnipodKit's `PayloadSplitter` for 244-byte Omnipod 5 packets.
#[cfg(feature = "o5")]
pub fn dash_link_fragment_o5(raw: &[u8], emit: &mut dyn FnMut(&[u8])) {
    let s = DASH_O5_PACKET;
    let n = raw.len();
    let mut b = [0u8; DASH_PKT_MAX];
    let c = crc32(raw).to_be_bytes();

    if n <= s - O5_FIRST_HEADER_MID {
        let end = n.min(s - O5_FIRST_HEADER);
        b[0] = 0;
        b[1] = 0;
        b[2..6].copy_from_slice(&c);
        b[6] = n as u8;
        b[7..7 + end].copy_from_slice(&raw[..end]);
        emit(&b[..7 + end]);
        if n > end {
            b[..s].fill(0);
            b[0] = 1;
            b[1] = (n - end) as u8;
            b[2..2 + n - end].copy_from_slice(&raw[end..]);
            emit(&b[..s]);
        }
        return;
    }

    let first_cap = s - O5_FIRST_HEADER_MID;
    let mid_cap = s - 1;
    let last_cap = s - O5_LAST_HEADER;
    let middles = (n - first_cap) / mid_cap;
    let rest = n - middles * mid_cap - first_cap;

    b[0] = 0;
    b[1] = (middles + 1) as u8;
    b[2..2 + first_cap].copy_from_slice(&raw[..first_cap]);
    emit(&b[..s]);

    for i in 1..=middles {
        b[0] = i as u8;
        let off = first_cap + (i - 1) * mid_cap;
        b[1..1 + mid_cap].copy_from_slice(&raw[off..off + mid_cap]);
        emit(&b[..s]);
    }

    let at = first_cap + middles * mid_cap;
    let end = rest.min(last_cap);
    b[..s].fill(0);
    b[0] = (middles + 1) as u8;
    b[1] = rest as u8;
    b[2..6].copy_from_slice(&c);
    b[O5_LAST_HEADER..O5_LAST_HEADER + end].copy_from_slice(&raw[at..at + end]);
    emit(&b[..s]);

    if rest > last_cap {
        let rem = rest - last_cap;
        b[..s].fill(0);
        b[0] = (middles + 2) as u8;
        b[1] = rem as u8;
        b[2..2 + rem].copy_from_slice(&raw[at + last_cap..at + last_cap + rem]);
        emit(&b[..s]);
    }
}

pub fn dash_link_read_msg(
    is_o5: bool,
    io: &mut dyn DashIo,
    on_conn: &mut dyn FnMut(bool),
    timeout_ms: u32,
) -> (DashLinkStatus, Option<DashMsg>) {
    #[cfg(feature = "o5")]
    if is_o5 {
        return o5_read_msg(io, on_conn, timeout_ms);
    }
    #[cfg(not(feature = "o5"))]
    let _ = is_o5;

    let deadline = if timeout_ms == DASH_WAIT_FOREVER {
        None
    } else {
        Some(io.now_ms() + i64::from(timeout_ms))
    };

    loop {
        let wait = match deadline {
            None => DASH_WAIT_FOREVER,
            Some(dl) => {
                let left = dl - io.now_ms();
                if left <= 0 {
                    return (DashLinkStatus::Timeout, None);
                }
                left as u32
            }
        };
        let (r, pkt) = dash_link_read_cmd(io, on_conn, wait);
        if r != DashLinkStatus::Ok {
            return (r, None);
        }
        if pkt.first().copied() != Some(CMD_RTS) {
            continue;
        }
        let (r, buf, checksum) = read_after_rts(io, on_conn);
        if r == DashLinkStatus::Error {
            io.notify_cmd(&[CMD_FAIL]);
            continue;
        }
        if r != DashLinkStatus::Ok {
            return (r, None);
        }
        let want = u32::from_be_bytes(checksum);
        if crc32(&buf) != want {
            io.notify_cmd(&[CMD_FAIL]);
            continue;
        }
        io.notify_cmd(&[CMD_SUCCESS]);
        if let Some(m) = DashMsg::unmarshal(&buf) {
            return (DashLinkStatus::Ok, Some(m));
        }
    }
}

pub fn dash_link_needs_success(n: usize) -> bool {
    n > 18
}

/// DASH 20-byte packet fragmentation, preserving the Go simulator's exact quirks.
pub fn dash_link_fragment(raw: &[u8], emit: &mut dyn FnMut(&[u8])) {
    let n = raw.len();
    let mut b = [0u8; DASH_PKT_MAX];
    let sum = crc32(raw).to_be_bytes();

    if n <= 18 {
        let end = n.min(14);
        b[0] = 0;
        b[1] = 0;
        b[2..6].copy_from_slice(&sum);
        b[6] = n as u8;
        b[7..7 + end].copy_from_slice(&raw[..end]);
        emit(&b[..7 + end]);
        if n > 14 {
            let rem = n - 14;
            b[0] = 0;
            b[1] = rem as u8;
            b[2..2 + rem].copy_from_slice(&raw[14..]);
            emit(&b[..2 + rem]);
        }
        return;
    }

    let full = (n - 18) / 19;
    let rest = n - full * 19 - 18;
    b[0] = 0;
    b[1] = (full + 1) as u8;
    b[2..20].copy_from_slice(&raw[..18]);
    emit(&b[..20]);

    let mut index = 1usize;
    while index <= full {
        b[0] = index as u8;
        let off = (index - 1) * 19 + 18;
        b[1..20].copy_from_slice(&raw[off..off + 19]);
        emit(&b[..20]);
        index += 1;
    }

    let end = rest.min(14);
    b[0] = index as u8;
    b[1] = rest as u8;
    b[2..6].copy_from_slice(&sum);
    let at = full * 19 + 18;
    b[6..6 + end].copy_from_slice(&raw[at..at + end]);
    emit(&b[..6 + end]);

    if rest > 14 {
        index += 1;
        b[0] = index as u8;
        let rem = rest - 14;
        b[1] = rem as u8;
        b[2..2 + rem].copy_from_slice(&raw[at + 14..at + 14 + rem]);
        let mut l = rem + 2;
        while l < 20 {
            b[l] = 0;
            l += 1;
        }
        emit(&b[..l]);
    }
}

pub fn dash_link_write_raw(
    is_o5: bool,
    io: &mut dyn DashIo,
    on_conn: &mut dyn FnMut(bool),
    raw: &[u8],
) -> DashLinkStatus {
    #[cfg(feature = "o5")]
    if is_o5 {
        dash_link_fragment_o5(raw, &mut |pkt| io.notify_data(pkt));
        return expect_cmd(io, on_conn, CMD_SUCCESS);
    }
    #[cfg(not(feature = "o5"))]
    let _ = is_o5;

    io.notify_cmd(&[CMD_RTS]);
    let r = expect_cmd(io, on_conn, CMD_CTS);
    if r != DashLinkStatus::Ok {
        return r;
    }
    dash_link_fragment(raw, &mut |pkt| io.notify_data(pkt));
    if dash_link_needs_success(raw.len()) {
        return expect_cmd(io, on_conn, CMD_SUCCESS);
    }
    DashLinkStatus::Ok
}

pub fn dash_link_write_msg(
    is_o5: bool,
    io: &mut dyn DashIo,
    on_conn: &mut dyn FnMut(bool),
    m: &DashMsg,
) -> DashLinkStatus {
    let mut tx = [0u8; DASH_MSG_MAX + 32];
    let Some(n) = m.marshal(&mut tx) else {
        return DashLinkStatus::Error;
    };
    dash_link_write_raw(is_o5, io, on_conn, &tx[..n])
}
