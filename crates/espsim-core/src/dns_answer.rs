//! The captive portal's DNS answer builder: pure, no sockets, no allocations.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

const DNS_HEADER_LEN: usize = 12;
const DNS_TYPE_A: u16 = 1;
const DNS_CLASS_IN: u16 = 1;
pub const DNS_TTL_SEC: u32 = 300;
const DNS_ANSWER_LEN: usize = 16;

/// The board's access point IPv4 address.
pub const PORTAL_IP: [u8; 4] = [192, 168, 4, 1];

/// Advance past a DNS name at `off`. A compression pointer or root label ends
/// the name; truncated or invalid labels return `None`.
fn skip_name(p: &[u8], off: usize) -> Option<usize> {
    let mut i = off;
    loop {
        let label = *p.get(i)?;
        if label == 0 {
            return Some(i + 1);
        }
        if (label & 0xC0) == 0xC0 {
            if i + 1 >= p.len() {
                return None;
            }
            return Some(i + 2);
        }
        if (label & 0xC0) != 0 || label > 63 {
            return None;
        }
        i = i.checked_add(1 + usize::from(label))?;
        if i > p.len() {
            return None;
        }
    }
}

fn get_u16(p: &[u8], off: usize) -> Option<u16> {
    let bytes = p.get(off..off + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn put_u16(p: &mut [u8], off: usize, v: u16) {
    let bytes = v.to_be_bytes();
    p[off] = bytes[0];
    p[off + 1] = bytes[1];
}

/// Build a reply to a DNS query.
///
/// Every A/IN question is answered with [`PORTAL_IP`] (`192.168.4.1`); other
/// question types are left unanswered (NOERROR, no record). The query id,
/// question name, and question type/class are echoed; any additional section
/// in the query is dropped.
///
/// Returns `Some(reply_len)`, or `None` if the query is malformed/truncated or
/// `reply` is too small.
pub fn dns_build_reply(query: &[u8], reply: &mut [u8]) -> Option<usize> {
    if query.len() < DNS_HEADER_LEN {
        return None;
    }

    let questions = get_u16(query, 4)?;
    let mut pos = DNS_HEADER_LEN;
    let mut answers = 0usize;

    // First pass: validate question section and count A/IN questions.
    for _ in 0..questions {
        pos = skip_name(query, pos)?;
        let qtype = get_u16(query, pos)?;
        let qclass = get_u16(query, pos + 2)?;
        if qtype == DNS_TYPE_A && qclass == DNS_CLASS_IN {
            answers += 1;
        }
        pos += 4;
    }

    let question_end = pos;
    let need = question_end.checked_add(answers.checked_mul(DNS_ANSWER_LEN)?)?;
    if need > reply.len() {
        return None;
    }

    // Echo only header and question section.
    reply[..question_end].copy_from_slice(&query[..question_end]);
    reply[2] |= 0x80; // QR: response
    put_u16(reply, 4, questions);
    put_u16(reply, 6, u16::try_from(answers).ok()?);
    put_u16(reply, 8, 0);
    put_u16(reply, 10, 0);

    // Second pass: append one answer per A/IN question.
    let mut out = question_end;
    pos = DNS_HEADER_LEN;
    for _ in 0..questions {
        let name_off = pos;
        pos = skip_name(query, pos)?;
        let qtype = get_u16(query, pos)?;
        let qclass = get_u16(query, pos + 2)?;
        pos += 4;
        if qtype != DNS_TYPE_A || qclass != DNS_CLASS_IN {
            continue;
        }

        reply[out] = 0xC0 | ((name_off >> 8) as u8 & 0x3F);
        reply[out + 1] = (name_off & 0xFF) as u8;
        put_u16(reply, out + 2, DNS_TYPE_A);
        put_u16(reply, out + 4, DNS_CLASS_IN);
        let ttl = DNS_TTL_SEC.to_be_bytes();
        reply[out + 6..out + 10].copy_from_slice(&ttl);
        put_u16(reply, out + 10, 4);
        reply[out + 12..out + 16].copy_from_slice(&PORTAL_IP);
        out += DNS_ANSWER_LEN;
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_name(out: &mut [u8], mut off: usize, name: &str) -> usize {
        for label in name.split('.').filter(|s| !s.is_empty()) {
            let b = label.as_bytes();
            assert!(b.len() <= 63);
            out[off] = b.len() as u8;
            off += 1;
            out[off..off + b.len()].copy_from_slice(b);
            off += b.len();
        }
        out[off] = 0;
        off + 1
    }

    fn make_query(q: &mut [u8], id: u16, qtype: u16, name: &str) -> usize {
        q[..12].fill(0);
        q[0] = (id >> 8) as u8;
        q[1] = id as u8;
        q[2] = 0x01; // RD
        q[5] = 1; // qdcount
        let mut n = put_name(q, 12, name);
        q[n] = (qtype >> 8) as u8;
        q[n + 1] = qtype as u8;
        q[n + 2] = 0;
        q[n + 3] = 1; // IN
        n += 4;
        n
    }

    #[test]
    fn a_query() {
        let mut q = [0u8; 128];
        let mut r = [0u8; 256];
        let qlen = make_query(&mut q, 0x1234, 1, "example.com");
        let rlen = dns_build_reply(&q[..qlen], &mut r).unwrap();

        assert_eq!(rlen, qlen + 16);
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_ne!(r[2] & 0x80, 0);
        assert_eq!(&r[4..6], &[0, 1]);
        assert_eq!(&r[6..8], &[0, 1]);
        assert_eq!(&r[8..12], &[0, 0, 0, 0]);
        assert_eq!(&r[12..qlen], &q[12..qlen]);

        assert_eq!(&r[qlen..qlen + 2], &[0xC0, 12]);
        assert_eq!(&r[qlen + 2..qlen + 4], &[0, 1]);
        assert_eq!(&r[qlen + 4..qlen + 6], &[0, 1]);
        assert_eq!(&r[qlen + 6..qlen + 10], &[0, 0, 1, 44]);
        assert_eq!(&r[qlen + 10..qlen + 12], &[0, 4]);
        assert_eq!(&r[qlen + 12..qlen + 16], &[192, 168, 4, 1]);
    }

    #[test]
    fn trailing_dot() {
        let mut q = [0u8; 128];
        let mut dotted = [0u8; 128];
        let mut r = [0u8; 256];
        let qlen = make_query(&mut q, 0x0001, 1, "www.example.com");
        let dlen = make_query(&mut dotted, 0x0001, 1, "www.example.com.");
        assert_eq!(qlen, dlen);
        assert_eq!(&q[..qlen], &dotted[..dlen]);

        let rlen = dns_build_reply(&dotted[..dlen], &mut r).unwrap();
        assert_eq!(rlen, dlen + 16);
        assert_eq!(&r[6..8], &[0, 1]);
        assert_eq!(&r[dlen..dlen + 2], &[0xC0, 12]);
    }

    #[test]
    fn non_a_queries() {
        let mut q = [0u8; 128];
        let mut r = [0u8; 256];
        let qlen = make_query(&mut q, 0x4321, 28, "example.com"); // AAAA
        let rlen = dns_build_reply(&q[..qlen], &mut r).unwrap();
        assert_eq!(rlen, qlen);
        assert_eq!(&r[0..2], &[0x43, 0x21]);
        assert_ne!(r[2] & 0x80, 0);
        assert_eq!(&r[4..6], &[0, 1]);
        assert_eq!(&r[6..8], &[0, 0]);
        assert_eq!(&r[12..qlen], &q[12..qlen]);

        let qlen = make_query(&mut q, 0x0002, 16, "example.com"); // TXT
        let rlen = dns_build_reply(&q[..qlen], &mut r).unwrap();
        assert_eq!(rlen, qlen);
        assert_eq!(&r[6..8], &[0, 0]);
    }

    #[test]
    fn truncated_and_short() {
        let mut q = [0u8; 128];
        let mut r = [0u8; 256];

        q[5] = 1;
        assert_eq!(dns_build_reply(&q[..12], &mut r), None);

        let qlen = make_query(&mut q, 0x0003, 1, "example.com");
        assert_eq!(dns_build_reply(&q[..qlen - 2], &mut r), None);

        q[..12].fill(0);
        q[5] = 1;
        let name_end = put_name(&mut q, 12, "example.com");
        assert_eq!(dns_build_reply(&q[..name_end], &mut r), None);
        assert_eq!(dns_build_reply(&q[..name_end + 2], &mut r), None);

        assert_eq!(dns_build_reply(&q[..11], &mut r), None);
    }

    #[test]
    fn echoed_id_and_small_buffer() {
        let mut q = [0u8; 128];
        let mut r = [0u8; 256];
        let qlen = make_query(&mut q, 0xBEEF, 1, "id.example");
        let rlen = dns_build_reply(&q[..qlen], &mut r).unwrap();
        assert_eq!(rlen, qlen + 16);
        assert_eq!(&r[0..2], &[0xBE, 0xEF]);

        let qlen = make_query(&mut q, 0x0102, 1, "id.example");
        let rlen = dns_build_reply(&q[..qlen], &mut r).unwrap();
        assert_eq!(rlen, qlen + 16);
        assert_eq!(&r[0..2], &[0x01, 0x02]);

        let qlen = make_query(&mut q, 0x0004, 1, "example.com");
        assert_eq!(dns_build_reply(&q[..qlen], &mut r[..qlen + 15]), None);
        assert_eq!(
            dns_build_reply(&q[..qlen], &mut r[..qlen + 16]),
            Some(qlen + 16)
        );
    }

    #[test]
    fn two_questions_and_input_pointer() {
        let mut q = [0u8; 256];
        let mut r = [0u8; 512];
        q[0] = 0x55;
        q[1] = 0x66;
        q[2] = 0x01;
        q[5] = 2;
        let mut n = put_name(&mut q, 12, "a.example");
        q[n + 1] = 1;
        q[n + 3] = 1;
        n += 4;
        let second = n;
        n = put_name(&mut q, n, "b.example");
        q[n + 1] = 1;
        q[n + 3] = 1;
        n += 4;

        let rlen = dns_build_reply(&q[..n], &mut r).unwrap();
        assert_eq!(rlen, n + 32);
        assert_eq!(&r[6..8], &[0, 2]);
        assert_eq!(&r[n..n + 2], &[0xC0, 12]);
        assert_eq!(
            &r[n + 16..n + 18],
            &[0xC0 | (second >> 8) as u8, second as u8]
        );

        // Input compression pointer in second question.
        q.fill(0);
        q[0] = 0xAA;
        q[1] = 0xBB;
        q[2] = 0x01;
        q[5] = 2;
        let mut n = put_name(&mut q, 12, "example.com");
        q[n + 1] = 1;
        q[n + 3] = 1;
        n += 4;
        let second = n;
        q[n] = 0xC0;
        q[n + 1] = 0x0C;
        q[n + 3] = 1;
        q[n + 5] = 1;
        n += 6;

        let rlen = dns_build_reply(&q[..n], &mut r).unwrap();
        assert_eq!(rlen, n + 32);
        assert_eq!(&r[0..2], &[0xAA, 0xBB]);
        assert_eq!(&r[6..8], &[0, 2]);
        assert_eq!(&r[n..n + 2], &[0xC0, 12]);
        assert_eq!(
            &r[n + 16..n + 18],
            &[0xC0 | (second >> 8) as u8, second as u8]
        );
        assert_eq!(&r[second..second + 2], &[0xC0, 0x0C]);
    }

    #[test]
    fn no_questions() {
        let mut q = [0u8; 12];
        let mut r = [0u8; 64];
        q[0] = 0x77;
        q[1] = 0x88;
        q[2] = 0x01;
        let rlen = dns_build_reply(&q, &mut r).unwrap();
        assert_eq!(rlen, 12);
        assert_eq!(&r[0..2], &[0x77, 0x88]);
        assert_ne!(r[2] & 0x80, 0);
        assert_eq!(&r[4..12], &[0; 8]);
    }
}
