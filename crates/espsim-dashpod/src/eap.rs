//! EAP-AKA session establishment using Milenage (3GPP TS 35.206).
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_crypto::milenage;

use crate::{DashMsg, DASH_MSG_SESSION};

const CODE_RESPONSE: u8 = 2;
const CODE_SUCCESS: u8 = 3;
const CODE_FAILURE: u8 = 4;
const AT_RAND: u8 = 1;
const AT_AUTN: u8 = 2;
const AT_RES: u8 = 3;
const AT_CUSTOM_IV: u8 = 126;
const EAP_AKA: u8 = 0x17;
const SUBTYPE_AKA_CHALLENGE: u8 = 1;

pub const DASH_EAP_OP: [u8; 16] = [
    0xcd, 0xc2, 0x02, 0xd5, 0x12, 0x3e, 0x20, 0xf6, 0x2b, 0x6d, 0x67, 0x6a, 0xc7, 0x2c, 0xb3, 0x18,
];

#[derive(Clone, Debug, Default)]
pub struct DashEap {
    pub pod_id: [u8; 4],
    pub pdm_id: [u8; 4],
    pub k: [u8; 16],
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub res: [u8; 8],
    pub ck: [u8; 16],
    pub pod_iv: [u8; 4],
    pub pdm_iv: [u8; 4],
    pub sqn: u64,
    pub identifier: u8,
}

struct EapPkt<'a> {
    code: u8,
    identifier: u8,
    rand: Option<&'a [u8]>,
    autn: Option<&'a [u8]>,
    iv: Option<&'a [u8]>,
}

fn eap_parse(d: &[u8]) -> Option<EapPkt<'_>> {
    if d.len() < 4 || d[0] > CODE_FAILURE {
        return None;
    }
    let mut out = EapPkt {
        code: d[0],
        identifier: d[1],
        rand: None,
        autn: None,
        iv: None,
    };
    let len = usize::from(u16::from_be_bytes([d[2], d[3]]));
    if len <= 4 {
        return Some(out);
    }
    if len < d.len() || d.len() < 8 || d[4] != EAP_AKA {
        return None;
    }
    let mut t = &d[8..];
    while !t.is_empty() {
        if t.len() < 2 {
            return None;
        }
        let al = usize::from(t[1]) * 4;
        if al < 4 || al > t.len() {
            return None;
        }
        match t[0] {
            AT_RAND => {
                if al != 20 {
                    return None;
                }
                out.rand = Some(&t[4..20]);
            }
            AT_AUTN => {
                if al != 20 {
                    return None;
                }
                out.autn = Some(&t[4..20]);
            }
            AT_RES => {
                if al != 12 || u16::from_be_bytes([t[2], t[3]]) != 64 {
                    return None;
                }
            }
            AT_CUSTOM_IV => {
                if al != 8 {
                    return None;
                }
                out.iv = Some(&t[4..8]);
            }
            _ => return None,
        }
        t = &t[al..];
    }
    Some(out)
}

impl DashEap {
    pub fn new(ltk: &[u8; 16], sqn: u64) -> Self {
        Self {
            k: *ltk,
            sqn: sqn + 1,
            pod_iv: [0x0a; 4],
            ..Self::default()
        }
    }

    pub fn parse_challenge(&mut self, m: &DashMsg) -> bool {
        self.pdm_id = m.src;
        self.pod_id = m.dst;
        let Some(pkt) = eap_parse(&m.payload) else {
            return false;
        };
        let (Some(rand), Some(autn), Some(iv)) = (pkt.rand, pkt.autn, pkt.iv) else {
            return false;
        };
        self.rand.copy_from_slice(rand);
        self.autn.copy_from_slice(autn);
        self.pdm_iv.copy_from_slice(iv);
        self.identifier = pkt.identifier;
        true
    }

    pub fn response(&mut self) -> DashMsg {
        let mil = milenage(&self.k, &DASH_EAP_OP, &self.rand);
        self.res = mil.res;
        self.ck = mil.ck;

        let mut out = DashMsg::new(DASH_MSG_SESSION, self.pod_id, self.pdm_id);
        let d = &mut out.payload;
        d.push(CODE_RESPONSE);
        d.push(self.identifier);
        d.push(0);
        d.push(0);
        d.push(EAP_AKA);
        d.push(SUBTYPE_AKA_CHALLENGE);
        d.push(0);
        d.push(0);
        d.push(AT_RES);
        d.push(3);
        d.push(0);
        d.push(64);
        d.extend_from_slice(&self.res);
        d.push(AT_CUSTOM_IV);
        d.push(2);
        d.push(0);
        d.push(0);
        d.extend_from_slice(&self.pod_iv);
        let len = d.len() as u16;
        d[2] = (len >> 8) as u8;
        d[3] = len as u8;
        out
    }

    pub fn parse_success(m: &DashMsg) -> bool {
        matches!(eap_parse(&m.payload), Some(p) if p.code == CODE_SUCCESS)
    }

    pub fn session(&self) -> ([u8; 16], [u8; 8]) {
        let mut prefix = [0u8; 8];
        prefix[0..4].copy_from_slice(&self.pdm_iv);
        prefix[4..8].copy_from_slice(&self.pod_iv);
        (self.ck, prefix)
    }
}
