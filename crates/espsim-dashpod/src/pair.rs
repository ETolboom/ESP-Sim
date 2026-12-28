//! Omnipod DASH pairing: X25519 key exchange and CMAC confirmations.
//!
//! Like the Go simulator, the pod's private key and nonce are all zero
//! (clamped), so pairing derives deterministic keys for testing.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_crypto::{cmac, x25519, x25519_base};

use crate::{DashMsg, DASH_MSG_PAIRING};

#[derive(Clone, Debug, Default)]
pub struct DashPair {
    pub pod_priv: [u8; 32],
    pub pod_pub: [u8; 32],
    pub pod_nonce: [u8; 16],
    pub pdm_pub: [u8; 32],
    pub pdm_nonce: [u8; 16],
    pub shared: [u8; 32],
    pub conf_key: [u8; 16],
    pub ltk: [u8; 16],
    pub pod_conf: [u8; 16],
    pub pdm_conf: [u8; 16],
    pub pod_id: [u8; 4],
    pub pdm_id: [u8; 4],
    pub have_ltk: bool,
}

fn parse_fields<'a>(m: &'a DashMsg, names: &[&str]) -> Option<alloc::vec::Vec<&'a [u8]>> {
    let mut d = m.payload.as_slice();
    let mut vals = alloc::vec::Vec::with_capacity(names.len());
    for name in names {
        let nb = name.as_bytes();
        if d.len() < nb.len() + 2 || !d.starts_with(nb) {
            return None;
        }
        d = &d[nb.len()..];
        let l = usize::from(u16::from_be_bytes([d[0], d[1]]));
        if d.len() < 2 + l {
            return None;
        }
        vals.push(&d[2..2 + l]);
        d = &d[2 + l..];
    }
    Some(vals)
}

fn put_field(m: &mut DashMsg, name: &str, v: &[u8]) {
    m.payload.extend_from_slice(name.as_bytes());
    m.payload.extend_from_slice(&(v.len() as u16).to_be_bytes());
    m.payload.extend_from_slice(v);
}

impl DashPair {
    pub fn parse_sp1sp2(&mut self, m: &DashMsg) -> bool {
        if parse_fields(m, &["SP1=", ",SP2="]).is_none() {
            return false;
        }
        *self = Self {
            pod_id: m.dst,
            pdm_id: m.src,
            ..Self::default()
        };
        true
    }

    fn derive(&mut self) {
        self.shared = x25519(&self.pod_priv, &self.pdm_pub);

        let mut first = [0u8; 16];
        first[0..4].copy_from_slice(&self.pod_pub[28..32]);
        first[4..8].copy_from_slice(&self.pdm_pub[28..32]);
        first[8..12].copy_from_slice(&self.pod_nonce[12..16]);
        first[12..16].copy_from_slice(&self.pdm_nonce[12..16]);
        let inter = cmac(&first, &self.shared);

        let mut data = [0u8; 1 + 4 + 16 + 16 + 2];
        data[0] = 0x01;
        data[1..5].copy_from_slice(b"TWIt");
        data[5..21].copy_from_slice(&self.pod_nonce);
        data[21..37].copy_from_slice(&self.pdm_nonce);
        data[37] = 0x00;
        data[38] = 0x01;
        self.conf_key = cmac(&inter, &data);
        data[0] = 0x02;
        self.ltk = cmac(&inter, &data);
        self.have_ltk = true;

        let mut conf = [0u8; 6 + 32];
        conf[0..6].copy_from_slice(b"KC_2_U");
        conf[6..22].copy_from_slice(&self.pdm_nonce);
        conf[22..38].copy_from_slice(&self.pod_nonce);
        self.pdm_conf = cmac(&self.conf_key, &conf);

        conf[0..6].copy_from_slice(b"KC_2_V");
        conf[6..22].copy_from_slice(&self.pod_nonce);
        conf[22..38].copy_from_slice(&self.pdm_nonce);
        self.pod_conf = cmac(&self.conf_key, &conf);
    }

    pub fn parse_sps1(&mut self, m: &DashMsg) -> bool {
        let Some(vals) = parse_fields(m, &["SPS1="]) else {
            return false;
        };
        if vals[0].len() < 48 {
            return false;
        }
        self.pdm_pub.copy_from_slice(&vals[0][..32]);
        self.pdm_nonce.copy_from_slice(&vals[0][32..48]);
        self.pod_priv = [0u8; 32];
        self.pod_priv[0] &= 248;
        self.pod_priv[31] &= 127;
        self.pod_priv[31] |= 64;
        self.pod_nonce = [0u8; 16];
        self.pod_pub = x25519_base(&self.pod_priv);
        self.derive();
        true
    }

    pub fn sps1(&self) -> DashMsg {
        let mut v = [0u8; 48];
        v[..32].copy_from_slice(&self.pod_pub);
        v[32..48].copy_from_slice(&self.pod_nonce);
        let mut out = DashMsg::new(DASH_MSG_PAIRING, self.pod_id, self.pdm_id);
        put_field(&mut out, "SPS1=", &v);
        out
    }

    pub fn parse_sps2(&self, m: &DashMsg) -> bool {
        let Some(vals) = parse_fields(m, &["SPS2="]) else {
            return false;
        };
        vals[0].len() == 16 && vals[0] == self.pdm_conf
    }

    pub fn sps2(&self) -> DashMsg {
        let mut out = DashMsg::new(DASH_MSG_PAIRING, self.pod_id, self.pdm_id);
        put_field(&mut out, "SPS2=", &self.pod_conf);
        out
    }

    pub fn parse_sp0gp0(&self, m: &DashMsg) -> bool {
        m.payload == b"SP0,GP0"
    }

    pub fn p0(&self) -> DashMsg {
        let mut out = DashMsg::new(DASH_MSG_PAIRING, self.pod_id, self.pdm_id);
        put_field(&mut out, "P0=", &[0xa5]);
        out
    }
}
