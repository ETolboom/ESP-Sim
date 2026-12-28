//! Omnipod 5 P-256 certificate pairing, self-signed certificate generator,
//! AID setup commands, and 128-bit advertised service UUID.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

use espsim_crypto::{
    ccm_decrypt, ccm_encrypt, crc16_xmodem, p256_ecdh, p256_keygen, p256_public, p256_sign, sha256,
};

use crate::{DashMsg, DASH_MSG_PAIRING};

pub const DASH_O5_FIRMWARE_ID: [u8; 6] = [0x9b, 0x0a, 0xb9, 0x6a, 0x76, 0xf4];
const O5_ALGORITHM_P256_CERT: u8 = 0x09;

#[derive(Clone, Debug)]
pub struct DashO5Pair {
    pub pod_id: [u8; 4],
    pub pdm_id: [u8; 4],
    pub algorithm: u8,
    pub pod_priv: [u8; 32],
    pub pod_pub: [u8; 64],
    pub pod_nonce: [u8; 16],
    pub pdm_pub: [u8; 64],
    pub pdm_nonce: [u8; 16],
    pub conf: [u8; 16],
    pub ltk: [u8; 16],
    pub identity_key: [u8; 32],
}

impl Default for DashO5Pair {
    fn default() -> Self {
        Self {
            pod_id: [0; 4],
            pdm_id: [0; 4],
            algorithm: 0,
            pod_priv: [0; 32],
            pod_pub: [0; 64],
            pod_nonce: [0; 16],
            pdm_pub: [0; 64],
            pdm_nonce: [0; 16],
            conf: [0; 16],
            ltk: [0; 16],
            identity_key: [0; 32],
        }
    }
}

fn get_field<'a>(m: &'a DashMsg, key: &str) -> Option<&'a [u8]> {
    let kb = key.as_bytes();
    if m.payload.len() < kb.len() + 2 || !m.payload.starts_with(kb) {
        return None;
    }
    let l = usize::from(u16::from_be_bytes([
        m.payload[kb.len()],
        m.payload[kb.len() + 1],
    ]));
    if m.payload.len() < kb.len() + 2 + l {
        return None;
    }
    Some(&m.payload[kb.len() + 2..kb.len() + 2 + l])
}

fn reply(c: &DashO5Pair, key: &str, val: &[u8]) -> DashMsg {
    let mut out = DashMsg::new(DASH_MSG_PAIRING, c.pod_id, c.pdm_id);
    out.sas = true;
    out.payload.extend_from_slice(key.as_bytes());
    out.payload
        .extend_from_slice(&(val.len() as u16).to_be_bytes());
    out.payload.extend_from_slice(val);
    out
}

impl DashO5Pair {
    pub fn parse_sp1sp2(&mut self, m: &DashMsg) -> bool {
        if get_field(m, "SP1=").is_none() {
            return false;
        }
        let id_key = self.identity_key;
        *self = Self {
            identity_key: id_key,
            pod_id: m.dst,
            pdm_id: m.src,
            ..Self::default()
        };
        true
    }

    pub fn sps0(&mut self, input: &DashMsg) -> Option<DashMsg> {
        let v = get_field(input, "SPS0=")?;
        if v.len() != 5 {
            return None;
        }
        let crc = u16::from_be_bytes([v[3], v[4]]);
        if crc16_xmodem(&v[..3]) != crc {
            return None;
        }
        self.algorithm = v[2];
        let mut r = [0x00, 0x00, O5_ALGORITHM_P256_CERT, 0, 0];
        let out_crc = crc16_xmodem(&r[..3]);
        r[3] = (out_crc >> 8) as u8;
        r[4] = out_crc as u8;
        Some(reply(self, "SPS0=", &r))
    }

    /// `conf || ltk = SHA-256(len_be64 || field ...)` matching `O5KeyExchange.o5generateKeys`.
    pub fn derive(&mut self, shared: &[u8; 32]) {
        let mut buf = Vec::with_capacity(8 + 6 + 8 + 4 + 8 + 64 + 8 + 64 + 8 + 32);
        buf.extend_from_slice(&6u64.to_be_bytes());
        buf.extend_from_slice(&DASH_O5_FIRMWARE_ID);
        buf.extend_from_slice(&4u64.to_be_bytes());
        buf.extend_from_slice(&[0u8; 4]);
        buf.extend_from_slice(&64u64.to_be_bytes());
        buf.extend_from_slice(&self.pdm_pub);
        buf.extend_from_slice(&64u64.to_be_bytes());
        buf.extend_from_slice(&self.pod_pub);
        buf.extend_from_slice(&32u64.to_be_bytes());
        buf.extend_from_slice(shared);
        let digest = sha256(&buf);
        self.conf.copy_from_slice(&digest[..16]);
        self.ltk.copy_from_slice(&digest[16..32]);
    }

    pub fn sps1(&mut self, input: &DashMsg, rng: &mut dyn FnMut(&mut [u8])) -> Option<DashMsg> {
        let v = get_field(input, "SPS1=")?;
        if v.len() != 80 {
            return None;
        }
        self.pdm_pub.copy_from_slice(&v[..64]);
        self.pdm_nonce.copy_from_slice(&v[64..80]);
        self.pod_priv = p256_keygen(rng)?;
        rng(&mut self.pod_nonce);
        self.pod_pub = p256_public(&self.pod_priv)?;
        let shared = p256_ecdh(&self.pod_priv, &self.pdm_pub)?;
        self.derive(&shared);
        let mut r = [0u8; 80];
        r[..64].copy_from_slice(&self.pod_pub);
        r[64..80].copy_from_slice(&self.pod_nonce);
        Some(reply(self, "SPS1=", &r))
    }

    pub fn sps_nonce(&self, from_pdm: bool) -> [u8; 13] {
        let mut nonce = [0u8; 13];
        if from_pdm {
            nonce[0] = 0x01;
            nonce[1..7].copy_from_slice(&self.pdm_nonce[..6]);
            nonce[7..13].copy_from_slice(&self.pod_nonce[..6]);
        } else {
            nonce[0] = 0x02;
            nonce[1..7].copy_from_slice(&self.pod_nonce[..6]);
            nonce[7..13].copy_from_slice(&self.pdm_nonce[..6]);
        }
        nonce
    }

    pub fn pod_transcript(&self) -> [u8; 171] {
        let mut out = [0u8; 171];
        out[0] = 0x02;
        out[5..11].copy_from_slice(&DASH_O5_FIRMWARE_ID);
        out[11..75].copy_from_slice(&self.pod_pub);
        out[75..139].copy_from_slice(&self.pdm_pub);
        out[139..155].copy_from_slice(&self.pod_nonce);
        out[155..171].copy_from_slice(&self.pdm_nonce);
        out
    }

    fn open_phone(&mut self, input: &DashMsg, key: &str) -> Option<Vec<u8>> {
        let v = get_field(input, key)?;
        if v.len() < 8 {
            return None;
        }
        let nonce = self.sps_nonce(true);
        let mut buf = alloc::vec![0u8; v.len() - 8];
        ccm_decrypt(&self.conf, &nonce, &[], v, &mut buf).ok()?;
        dash_o5_nonce_increment(&mut self.pdm_nonce);
        Some(buf)
    }

    fn seal_pod(&mut self, key: &str, pt: &[u8]) -> DashMsg {
        let nonce = self.sps_nonce(false);
        let mut ct = alloc::vec![0u8; pt.len() + 8];
        ccm_encrypt(&self.conf, &nonce, &[], pt, &mut ct);
        dash_o5_nonce_increment(&mut self.pod_nonce);
        reply(self, key, &ct)
    }

    pub fn sps2_1(&mut self, input: &DashMsg) -> Option<DashMsg> {
        let _phone_cert = self.open_phone(input, "SPS2.1=")?;
        let cert = dash_o5_certificate(&self.identity_key)?;
        Some(self.seal_pod("SPS2.1=", &cert))
    }

    pub fn sps2(&mut self, input: &DashMsg) -> Option<DashMsg> {
        let phone = self.open_phone(input, "SPS2=")?;
        if phone.len() < 64 {
            return None;
        }
        let mut pt = dash_o5_certificate(&self.identity_key)?;
        let transcript = self.pod_transcript();
        let sig = p256_sign(&self.identity_key, &transcript)?;
        pt.extend_from_slice(&sig);
        Some(self.seal_pod("SPS2=", &pt))
    }
}

pub fn dash_o5_nonce_increment(nonce: &mut [u8; 16]) {
    for b in nonce.iter_mut().take(8) {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + val.len());
    out.push(tag);
    push_der_len(&mut out, val.len());
    out.extend_from_slice(val);
    out
}

fn der_uint(v: &[u8; 32]) -> Vec<u8> {
    let mut i = 0;
    while i < 31 && v[i] == 0 {
        i += 1;
    }
    let mut tmp = Vec::with_capacity(33);
    if (v[i] & 0x80) != 0 {
        tmp.push(0);
    }
    tmp.extend_from_slice(&v[i..]);
    tlv(0x02, &tmp)
}

/// Build the pod's self-signed X.509 v3 certificate for its P-256 identity key.
pub fn dash_o5_certificate(key: &[u8; 32]) -> Option<Vec<u8>> {
    const VERSION: [u8; 5] = [0xa0, 0x03, 0x02, 0x01, 0x02];
    const ECDSA_SHA256: [u8; 12] = [
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    const SPKI_HEADER: [u8; 27] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    const CN: &[u8] = b"ESP-Sim Omnipod 5 pod simulator";
    const VALIDITY: &[u8] = b"\x17\x0d260101000000Z\x17\x0d491231235959Z";
    const CN_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];

    let pub_key = p256_public(key)?;

    let mut rdn_inner = Vec::from(CN_OID);
    rdn_inner.extend_from_slice(&tlv(0x0c, CN));
    let name = tlv(0x30, &tlv(0x31, &tlv(0x30, &rdn_inner)));

    let mut serial = sha256(&pub_key);
    serial[0] = (serial[0] & 0x7f) | 0x40;

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&VERSION);
    tbs_body.extend_from_slice(&tlv(0x02, &serial[..8]));
    tbs_body.extend_from_slice(&ECDSA_SHA256);
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&tlv(0x30, VALIDITY));
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&SPKI_HEADER);
    tbs_body.extend_from_slice(&pub_key);
    let tbs = tlv(0x30, &tbs_body);

    let sig = p256_sign(key, &tbs)?;
    let r: [u8; 32] = sig[..32].try_into().ok()?;
    let s: [u8; 32] = sig[32..64].try_into().ok()?;
    let mut sig_inner = der_uint(&r);
    sig_inner.extend_from_slice(&der_uint(&s));
    let mut sigder = Vec::new();
    sigder.push(0x00);
    sigder.extend_from_slice(&tlv(0x30, &sig_inner));

    let mut cert_body = tbs;
    cert_body.extend_from_slice(&ECDSA_SHA256);
    cert_body.extend_from_slice(&tlv(0x03, &sigder));
    Some(tlv(0x30, &cert_body))
}

fn is_key(p: &[u8]) -> bool {
    if p.is_empty() {
        return false;
    }
    let mut dot = false;
    for &b in p {
        if b == b'.' {
            dot = true;
        } else if !b.is_ascii_digit() {
            return false;
        }
    }
    dot
}

/// Handles an Omnipod 5 AID command (`"S3.9=8,G3.9"`, `"SE255.2=..."`, `"G3.11"`).
pub fn dash_o5_aid(cmd: &[u8]) -> Option<Vec<u8>> {
    if cmd.len() > 2 && cmd[0] == b'S' && cmd[1] == b'E' {
        let eq = cmd.iter().position(|&b| b == b'=')?;
        let key = &cmd[2..eq];
        if !is_key(key) {
            return None;
        }
        let mut out = Vec::with_capacity(key.len() + 4);
        out.extend_from_slice(b"ES");
        out.extend_from_slice(key);
        out.extend_from_slice(b"=0");
        return Some(out);
    }
    if cmd.len() > 1 && cmd[0] == b'S' {
        let eq = cmd.iter().position(|&b| b == b'=')?;
        let key = &cmd[1..eq];
        if !is_key(key) {
            return None;
        }
        let kl = key.len();
        if cmd.len() < kl + 2 + kl + 2 {
            return None;
        }
        let tail_start = cmd.len() - kl - 2;
        if cmd[tail_start] != b',' || cmd[tail_start + 1] != b'G' || &cmd[tail_start + 2..] != key {
            return None;
        }
        let val = &cmd[eq + 1..tail_start];
        let mut out = Vec::with_capacity(kl + 1 + val.len());
        out.extend_from_slice(key);
        out.push(b'=');
        out.extend_from_slice(val);
        return Some(out);
    }
    if cmd.len() > 1 && cmd[0] == b'G' && is_key(&cmd[1..]) {
        let mut out = Vec::with_capacity(cmd.len() + 1);
        out.extend_from_slice(&cmd[1..]);
        out.extend_from_slice(b"=0");
        return Some(out);
    }
    None
}

/// Omnipod 5's 128-bit advertised service UUID in NimBLE (little-endian) byte order.
pub fn dash_o5_advertised_uuid(pdm_id: Option<&[u8; 4]>) -> [u8; 16] {
    let id = pdm_id.copied().unwrap_or([0xff, 0xff, 0xff, 0xfe]);
    let be = [
        0xce, 0x1f, 0x92, 0x3d, 0xc5, 0x39, 0x48, 0xea, 0x73, 0x00, 0x0a, id[0], id[1], id[2],
        id[3], 0x00,
    ];
    let mut le = [0u8; 16];
    for i in 0..16 {
        le[i] = be[15 - i];
    }
    le
}
