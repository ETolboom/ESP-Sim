//! AES-CMAC (RFC 4493), AES-CCM (RFC 3610, 13-byte nonce, 8-byte tag), and
//! Milenage (3GPP TS 35.206) built on AES-128.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use crate::{aes128_encrypt_block, CryptoError};

const CCM_TAG: usize = 8;

fn xor16(a: &mut [u8; 16], b: &[u8; 16]) {
    for i in 0..16 {
        a[i] ^= b[i];
    }
}

fn cmac_subkey(input: &[u8; 16]) -> [u8; 16] {
    let carry = (input[0] & 0x80) != 0;
    let mut out = [0u8; 16];
    for i in 0..15 {
        out[i] = (input[i] << 1) | (input[i + 1] >> 7);
    }
    out[15] = input[15] << 1;
    if carry {
        out[15] ^= 0x87;
    }
    out
}

pub fn cmac(key: &[u8; 16], m: &[u8]) -> [u8; 16] {
    let l = aes128_encrypt_block(key, &[0u8; 16]);
    let k1 = cmac_subkey(&l);
    let k2 = cmac_subkey(&k1);

    let blocks = m.len().div_ceil(16).max(1);
    let complete = !m.is_empty() && m.len().is_multiple_of(16);

    let mut x = [0u8; 16];
    for i in 0..(blocks - 1) {
        let blk: [u8; 16] = m[16 * i..16 * (i + 1)].try_into().unwrap();
        xor16(&mut x, &blk);
        x = aes128_encrypt_block(key, &x);
    }

    let rest = &m[16 * (blocks - 1)..];
    let mut last = [0u8; 16];
    last[..rest.len()].copy_from_slice(rest);
    if complete {
        xor16(&mut last, &k1);
    } else {
        last[rest.len()] = 0x80;
        xor16(&mut last, &k2);
    }
    xor16(&mut x, &last);
    aes128_encrypt_block(key, &x)
}

fn ccm_mac(key: &[u8; 16], nonce: &[u8; 13], aad: &[u8], pt: &[u8]) -> [u8; 16] {
    let mut x = [0u8; 16];
    x[0] = (if !aad.is_empty() { 0x40 } else { 0 }) | (((CCM_TAG - 2) / 2) as u8) << 3 | 1;
    x[1..14].copy_from_slice(nonce);
    let len_bytes = (pt.len() as u16).to_be_bytes();
    x[14] = len_bytes[0];
    x[15] = len_bytes[1];
    x = aes128_encrypt_block(key, &x);

    if !aad.is_empty() {
        let mut blk = [0u8; 16];
        let aad_len_be = (aad.len() as u16).to_be_bytes();
        blk[0] = aad_len_be[0];
        blk[1] = aad_len_be[1];
        let mut used = 2usize;
        let mut i = 0usize;
        while i < aad.len() {
            let take = (16 - used).min(aad.len() - i);
            blk[used..used + take].copy_from_slice(&aad[i..i + take]);
            i += take;
            used += take;
            if used == 16 || i == aad.len() {
                xor16(&mut x, &blk);
                x = aes128_encrypt_block(key, &x);
                blk = [0u8; 16];
                used = 0;
            }
        }
    }

    for chunk in pt.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        xor16(&mut x, &blk);
        x = aes128_encrypt_block(key, &x);
    }

    x
}

fn ccm_ctr(key: &[u8; 16], nonce: &[u8; 13], i: u16) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 1;
    a[1..14].copy_from_slice(nonce);
    let ib = i.to_be_bytes();
    a[14] = ib[0];
    a[15] = ib[1];
    aes128_encrypt_block(key, &a)
}

fn ccm_crypt(key: &[u8; 16], nonce: &[u8; 13], input: &[u8], out: &mut [u8]) {
    for (idx, chunk) in input.chunks(16).enumerate() {
        let s = ccm_ctr(key, nonce, (idx + 1) as u16);
        let off = idx * 16;
        for (k, &b) in chunk.iter().enumerate() {
            out[off + k] = b ^ s[k];
        }
    }
}

pub fn ccm_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    pt: &[u8],
    out: &mut [u8],
) -> usize {
    let t = ccm_mac(key, nonce, aad, pt);
    let s0 = ccm_ctr(key, nonce, 0);
    ccm_crypt(key, nonce, pt, &mut out[..pt.len()]);
    for k in 0..CCM_TAG {
        out[pt.len() + k] = t[k] ^ s0[k];
    }
    pt.len() + CCM_TAG
}

pub fn ccm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    ct_tag: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    if ct_tag.len() < CCM_TAG {
        return Err(CryptoError);
    }
    let len = ct_tag.len() - CCM_TAG;
    if out.len() < len {
        return Err(CryptoError);
    }
    let want = &ct_tag[len..];
    ccm_crypt(key, nonce, &ct_tag[..len], &mut out[..len]);
    let t = ccm_mac(key, nonce, aad, &out[..len]);
    let s0 = ccm_ctr(key, nonce, 0);
    let mut diff = 0u8;
    for k in 0..CCM_TAG {
        diff |= (t[k] ^ s0[k]) ^ want[k];
    }
    if diff == 0 {
        Ok(len)
    } else {
        Err(CryptoError)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MilenageOut {
    pub res: [u8; 8],
    pub ck: [u8; 16],
    pub ik: [u8; 16],
    pub ak: [u8; 6],
}

fn milenage_out(
    k: &[u8; 16],
    opc: &[u8; 16],
    temp: &[u8; 16],
    rot_bytes: usize,
    c_last: u8,
) -> [u8; 16] {
    let mut x = [0u8; 16];
    for (i, slot) in x.iter_mut().enumerate() {
        let j = (i + rot_bytes) % 16;
        *slot = temp[j] ^ opc[j];
    }
    x[15] ^= c_last;
    let mut out = aes128_encrypt_block(k, &x);
    xor16(&mut out, opc);
    out
}

pub fn milenage(k: &[u8; 16], op: &[u8; 16], rand: &[u8; 16]) -> MilenageOut {
    let mut opc = aes128_encrypt_block(k, op);
    xor16(&mut opc, op);

    let mut temp = *rand;
    xor16(&mut temp, &opc);
    temp = aes128_encrypt_block(k, &temp);

    let out2 = milenage_out(k, &opc, &temp, 0, 1);
    let ck = milenage_out(k, &opc, &temp, 4, 2);
    let ik = milenage_out(k, &opc, &temp, 8, 4);

    let mut res = [0u8; 8];
    res.copy_from_slice(&out2[8..16]);
    let mut ak = [0u8; 6];
    ak.copy_from_slice(&out2[0..6]);

    MilenageOut { res, ck, ik, ak }
}
