//! Shared `#![no_std]` cryptographic and CRC primitives for ESP-Sim.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

#![no_std]

extern crate alloc;

pub mod ccm_cmac;
pub mod crc;
pub mod ecjpake;
pub mod sha1;
pub mod x25519;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, Nonce as GcmNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey, SecretKey};
use sha2::{Digest, Sha256};

pub use ccm_cmac::{ccm_decrypt, ccm_encrypt, cmac, milenage, MilenageOut};
pub use crc::{crc16_ccitt_false, crc16_omnipod, crc16_xmodem, crc32};
pub use ecjpake::{EcJpake, EcJpakeRole, JPAKE_CLIENT_R2_LEN, JPAKE_R1_LEN, JPAKE_SERVER_R2_LEN};
pub use sha1::{hmac_sha1, sha1};
pub use x25519::{x25519, x25519_base};

/// Encrypt a single 16-byte block with AES-128.
pub fn aes128_encrypt_block(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(key.into());
    let mut block = (*input).into();
    cipher.encrypt_block(&mut block);
    block.into()
}

/// Encrypt `plaintext` with AES-256-CBC and PKCS#7 padding into `out`.
/// Returns `Some(written_len)` or `None` if `out` is too small.
pub fn aes256_cbc_encrypt_pkcs7(
    key: &[u8; 32],
    iv: &[u8; 16],
    plaintext: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let pad = 16 - (plaintext.len() % 16);
    let total = plaintext.len() + pad;
    if out.len() < total {
        return None;
    }
    let cipher = Aes256::new(key.into());
    let mut prev = *iv;
    for chunk_idx in 0..(total / 16) {
        let off = chunk_idx * 16;
        let mut block = [pad as u8; 16];
        if off < plaintext.len() {
            let take = (plaintext.len() - off).min(16);
            block[..take].copy_from_slice(&plaintext[off..off + take]);
        }
        for i in 0..16 {
            block[i] ^= prev[i];
        }
        let mut gblock = block.into();
        cipher.encrypt_block(&mut gblock);
        let encrypted: [u8; 16] = gblock.into();
        out[off..off + 16].copy_from_slice(&encrypted);
        prev = encrypted;
    }
    Some(total)
}

/// Error returned by fallible crypto operations (invalid length, bad tag, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoError;

/// AES-256-GCM with 12-byte nonce. Writes `ciphertext || tag(16)` into `out`.
pub fn aes256_gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    pt: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    if out.len() < pt.len() + 16 {
        return Err(CryptoError);
    }
    let cipher = Aes256Gcm::new(key.into());
    out[..pt.len()].copy_from_slice(pt);
    let tag = cipher
        .encrypt_in_place_detached(GcmNonce::from_slice(nonce), b"", &mut out[..pt.len()])
        .map_err(|_| CryptoError)?;
    out[pt.len()..pt.len() + 16].copy_from_slice(tag.as_slice());
    Ok(pt.len() + 16)
}

/// SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// HMAC-SHA256 (RFC 4231, 32 bytes).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// HKDF-Expand with HMAC-SHA256 (RFC 5869 §2.3).
pub fn hkdf_sha256_expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    if out.len() > 255 * 32 {
        return Err(CryptoError);
    }
    let mut t = [0u8; 32];
    let mut t_len = 0usize;
    let mut pos = 0usize;
    let mut counter = 1u8;
    while pos < out.len() {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(prk).expect("HMAC-SHA256 accepts any key length");
        mac.update(&t[..t_len]);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().into();
        t_len = 32;
        let take = (out.len() - pos).min(32);
        out[pos..pos + take].copy_from_slice(&t[..take]);
        pos += take;
        counter = counter.checked_add(1).ok_or(CryptoError)?;
    }
    Ok(())
}

/// PBKDF2-HMAC-SHA256 producing a 32-byte derived key.
pub fn pbkdf2_sha256(pass: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2::<Hmac<Sha256>>(pass, salt, iterations, &mut out)
        .expect("HMAC-SHA256 accepts any key length");
    out
}

/// Raw ChaCha20 20-round block permutation (RFC 8439 §2.3) without final
/// addition — the core of HChaCha20.
pub fn chacha20_rounds(x: &mut [u32; 16]) {
    #[inline]
    fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] ^= x[a];
        x[d] = x[d].rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] ^= x[c];
        x[b] = x[b].rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] ^= x[a];
        x[d] = x[d].rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] ^= x[c];
        x[b] = x[b].rotate_left(7);
    }

    for _ in 0..10 {
        qr(x, 0, 4, 8, 12);
        qr(x, 1, 5, 9, 13);
        qr(x, 2, 6, 10, 14);
        qr(x, 3, 7, 11, 15);
        qr(x, 0, 5, 10, 15);
        qr(x, 1, 6, 11, 12);
        qr(x, 2, 7, 8, 13);
        qr(x, 3, 4, 9, 14);
    }
}

/// ChaCha20-Poly1305 (RFC 8439, 12-byte nonce). Writes `ciphertext || tag(16)`.
pub fn chachapoly_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    pt: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    if out.len() < pt.len() + 16 {
        return Err(CryptoError);
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    out[..pt.len()].copy_from_slice(pt);
    let tag = cipher
        .encrypt_in_place_detached(ChaNonce::from_slice(nonce), b"", &mut out[..pt.len()])
        .map_err(|_| CryptoError)?;
    out[pt.len()..pt.len() + 16].copy_from_slice(tag.as_slice());
    Ok(pt.len() + 16)
}

/// ChaCha20-Poly1305 open. `ct_tag` is `ciphertext || tag(16)`.
pub fn chachapoly_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ct_tag: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    if ct_tag.len() < 16 {
        return Err(CryptoError);
    }
    let ct_len = ct_tag.len() - 16;
    if out.len() < ct_len {
        return Err(CryptoError);
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    out[..ct_len].copy_from_slice(&ct_tag[..ct_len]);
    let tag = (&ct_tag[ct_len..]).into();
    cipher
        .decrypt_in_place_detached(ChaNonce::from_slice(nonce), b"", &mut out[..ct_len], tag)
        .map_err(|_| CryptoError)?;
    Ok(ct_len)
}

/// Generate a valid P-256 private scalar using the supplied RNG callback.
pub fn p256_keygen(rng: &mut dyn FnMut(&mut [u8])) -> Option<[u8; 32]> {
    let mut priv_bytes = [0u8; 32];
    for _ in 0..16 {
        rng(&mut priv_bytes);
        if SecretKey::from_slice(&priv_bytes).is_ok() {
            return Some(priv_bytes);
        }
    }
    None
}

/// Derive the uncompressed P-256 public key `x || y` (64 bytes).
pub fn p256_public(priv_key: &[u8; 32]) -> Option<[u8; 64]> {
    let sk = SecretKey::from_slice(priv_key).ok()?;
    let pt = sk.public_key().to_encoded_point(false);
    let bytes = pt.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return None;
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes[1..65]);
    Some(out)
}

/// P-256 ECDH returning the raw x-coordinate shared secret (32 bytes).
pub fn p256_ecdh(priv_key: &[u8; 32], peer_pub: &[u8; 64]) -> Option<[u8; 32]> {
    let sk = SecretKey::from_slice(priv_key).ok()?;
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..65].copy_from_slice(peer_pub);
    let ep = EncodedPoint::from_bytes(sec1).ok()?;
    let pk = Option::<PublicKey>::from(PublicKey::from_encoded_point(&ep))?;
    let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let mut out = [0u8; 32];
    out.copy_from_slice(shared.raw_secret_bytes().as_slice());
    Some(out)
}

/// P-256 ECDSA sign over SHA-256(`msg`), returning raw `r || s` (64 bytes).
pub fn p256_sign(priv_key: &[u8; 32], msg: &[u8]) -> Option<[u8; 64]> {
    let sk = SigningKey::from_slice(priv_key).ok()?;
    let hash = sha256(msg);
    let sig: Signature = sk.sign_prehash(&hash).ok()?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&sig.to_bytes());
    Some(out)
}

/// P-256 ECDSA verify over SHA-256(`msg`) with raw `r || s` (64 bytes).
pub fn p256_verify(pub_key: &[u8; 64], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..65].copy_from_slice(pub_key);
    let Ok(ep) = EncodedPoint::from_bytes(sec1) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_encoded_point(&ep) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(sig) else {
        return false;
    };
    let hash = sha256(msg);
    vk.verify_prehash(&hash, &signature).is_ok()
}

/// Standard padded Base64 encoding into `out`.
pub fn base64_encode(input: &[u8], out: &mut [u8]) -> Option<usize> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let need = input.len().div_ceil(3) * 4;
    if out.len() < need {
        return None;
    }
    let mut o = 0;
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out[o] = T[((n >> 18) & 0x3f) as usize];
        out[o + 1] = T[((n >> 12) & 0x3f) as usize];
        out[o + 2] = if chunk.len() > 1 {
            T[((n >> 6) & 0x3f) as usize]
        } else {
            b'='
        };
        out[o + 3] = if chunk.len() > 2 {
            T[(n & 0x3f) as usize]
        } else {
            b'='
        };
        o += 4;
    }
    Some(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(s.len() / 2);
        let b = s.as_bytes();
        let mut i = 0;
        while i + 1 < b.len() {
            let hi = (b[i] as char).to_digit(16).unwrap() as u8;
            let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }

    #[test]
    fn crc_vectors() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc16_ccitt_false(b"123456789"), 0x29B1);
        assert_eq!(crc16_xmodem(b"123456789"), 0x31C3);
    }

    #[test]
    fn cmac_rfc4493_vectors() {
        let key: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
        assert_eq!(
            cmac(&key, &[]),
            hex("bb1d6929e95937287fa37d129b756746").as_slice()
        );
        let msg = hex("6bc1bee22e409f96e93d7e117393172a");
        assert_eq!(
            cmac(&key, &msg),
            hex("070a16b46b4d4144f79bdd9dd04a287c").as_slice()
        );
        let msg64 = hex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        );
        assert_eq!(
            cmac(&key, &msg64),
            hex("51f0bebf7e3b9d92fc49741779363cfe").as_slice()
        );
    }

    #[test]
    fn ccm_rfc3610_vector() {
        let key: [u8; 16] = hex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf").try_into().unwrap();
        let nonce: [u8; 13] = hex("00000003020100a0a1a2a3a4a5").try_into().unwrap();
        let aad = hex("0001020304050607");
        let pt = hex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
        let want = hex("588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0");

        let mut out = [0u8; 64];
        let n = ccm_encrypt(&key, &nonce, &aad, &pt, &mut out);
        assert_eq!(n, 31);
        assert_eq!(&out[..n], want.as_slice());

        let mut back = [0u8; 64];
        let m = ccm_decrypt(&key, &nonce, &aad, &out[..n], &mut back).unwrap();
        assert_eq!(&back[..m], pt.as_slice());

        out[30] ^= 1;
        assert!(ccm_decrypt(&key, &nonce, &aad, &out[..n], &mut back).is_err());
    }

    #[test]
    fn x25519_rfc7748_vectors() {
        let s: [u8; 32] = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
            .try_into()
            .unwrap();
        let u: [u8; 32] = hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
            .try_into()
            .unwrap();
        let w: [u8; 32] = hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
            .try_into()
            .unwrap();
        assert_eq!(x25519(&s, &u), w);

        let s2: [u8; 32] = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .try_into()
            .unwrap();
        let w2: [u8; 32] = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
            .try_into()
            .unwrap();
        assert_eq!(x25519_base(&s2), w2);
    }

    #[test]
    fn milenage_3gpp_vector() {
        let k: [u8; 16] = hex("465b5ce8b199b49faa5f0a2ee238a6bc").try_into().unwrap();
        let op: [u8; 16] = hex("cdc202d5123e20f62b6d676ac72cb318").try_into().unwrap();
        let rnd: [u8; 16] = hex("23553cbe9637a89d218ae64dae47bf35").try_into().unwrap();
        let m = milenage(&k, &op, &rnd);
        assert_eq!(m.res, hex("a54211d5e3ba50bf").as_slice());
        assert_eq!(m.ck, hex("b40ba9a3c58b2a05bbf0d987b21bf8cb").as_slice());
        assert_eq!(m.ik, hex("f769bcd751044604127672711c6d3441").as_slice());
        assert_eq!(m.ak, hex("aa689c648370").as_slice());
    }

    #[test]
    fn p256_ecdh_ecdsa_and_aead_round_trip() {
        let mut seed = 1u8;
        let mut rng = |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                *b = seed;
                seed = seed.wrapping_add(17);
            }
        };
        let priv_a = p256_keygen(&mut rng).unwrap();
        let priv_b = p256_keygen(&mut rng).unwrap();
        let pub_a = p256_public(&priv_a).unwrap();
        let pub_b = p256_public(&priv_b).unwrap();
        assert_eq!(p256_ecdh(&priv_a, &pub_b), p256_ecdh(&priv_b, &pub_a));

        let sig = p256_sign(&priv_a, b"esp-sim test message").unwrap();
        assert!(p256_verify(&pub_a, b"esp-sim test message", &sig));
        assert!(!p256_verify(&pub_a, b"tampered", &sig));

        let key = [0x42u8; 32];
        let nonce = [0x07u8; 12];
        let mut ct = [0u8; 64];
        let n = chachapoly_seal(&key, &nonce, b"hello world", &mut ct).unwrap();
        assert_eq!(n, 11 + 16);
        let mut pt = [0u8; 64];
        let m = chachapoly_open(&key, &nonce, &ct[..n], &mut pt).unwrap();
        assert_eq!(&pt[..m], b"hello world");

        let g = aes256_gcm_seal(&key, &nonce, b"hello", &mut ct).unwrap();
        assert_eq!(g, 5 + 16);

        let mut b64 = [0u8; 16];
        let bl = base64_encode(b"Man", &mut b64).unwrap();
        assert_eq!(&b64[..bl], b"TWFu");
    }

    #[test]
    fn pbkdf2_vector() {
        let dk = pbkdf2_sha256(b"password", b"salt", 1);
        assert_eq!(
            dk,
            hex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b").as_slice()
        );
    }

    #[test]
    fn sha1_rfc3174_vectors() {
        assert_eq!(
            sha1(b""),
            hex("da39a3ee5e6b4b0d3255bfef95601890afd80709").as_slice()
        );
        assert_eq!(
            sha1(b"abc"),
            hex("a9993e364706816aba3e25717850c26c9cd0d89d").as_slice()
        );
        assert_eq!(
            sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            hex("84983e441c3bd26ebaae4aa1f95129e5e54670f1").as_slice()
        );
    }

    #[test]
    fn hmac_sha1_rfc2202_vectors() {
        assert_eq!(
            hmac_sha1(&[0x0b; 20], b"Hi There"),
            hex("b617318655057264e28bc0b6fb378c8ef146be00").as_slice()
        );
        assert_eq!(
            hmac_sha1(b"Jefe", b"what do ya want for nothing?"),
            hex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79").as_slice()
        );
        assert_eq!(
            hmac_sha1(&[0xaa; 20], &[0xdd; 50]),
            hex("125d7342b9ac11cd91a39af48aa17b4f63f175d3").as_slice()
        );
        // Case 6: key > 64 bytes
        assert_eq!(
            hmac_sha1(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            hex("aa4ae5e15272d00e95705637ce8a3b55ed402112").as_slice()
        );
    }

    #[test]
    fn hmac_sha256_and_hkdf_expand_vectors() {
        assert_eq!(
            hmac_sha256(&[0x0b; 20], b"Hi There"),
            hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7").as_slice()
        );
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843").as_slice()
        );
        // RFC 5869 test case 1 expand
        let prk = hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let mut okm = [0u8; 42];
        hkdf_sha256_expand(&prk, &info, &mut okm).unwrap();
        assert_eq!(
            okm.as_slice(),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
                .as_slice()
        );
    }

    #[test]
    fn ecjpake_agreement_mismatch_tamper_and_short_r() {
        fn make_rng(seed: u64) -> impl FnMut(&mut [u8]) {
            let mut s = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            move |out: &mut [u8]| {
                for b in out.iter_mut() {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    *b = (s >> 32) as u8;
                }
            }
        }

        // 20 deterministic iterations with matching code
        for i in 0u64..20 {
            let mut c_rng = make_rng(i * 2 + 1);
            let mut s_rng = make_rng(i * 2 + 2);
            let mut client = EcJpake::new(EcJpakeRole::Client, b"123456").unwrap();
            let mut server = EcJpake::new(EcJpakeRole::Server, b"123456").unwrap();

            let mut c_r1 = [0u8; JPAKE_R1_LEN];
            let mut s_r1 = [0u8; JPAKE_R1_LEN];
            client.write_round1(&mut c_rng, &mut c_r1).unwrap();
            server.write_round1(&mut s_rng, &mut s_r1).unwrap();
            client.read_round1(&s_r1).unwrap();
            server.read_round1(&c_r1).unwrap();

            let mut c_r2 = [0u8; JPAKE_CLIENT_R2_LEN];
            let mut s_r2 = [0u8; JPAKE_SERVER_R2_LEN];
            let cn = client.write_round2(&mut c_rng, &mut c_r2).unwrap();
            let sn = server.write_round2(&mut s_rng, &mut s_r2).unwrap();
            assert_eq!(cn, JPAKE_CLIENT_R2_LEN);
            assert_eq!(sn, JPAKE_SERVER_R2_LEN);
            client.read_round2(&s_r2).unwrap();
            server.read_round2(&c_r2).unwrap();

            assert_eq!(
                client.derive_secret().unwrap(),
                server.derive_secret().unwrap()
            );
        }

        // Wrong code derives different secret
        let mut c_rng = make_rng(100);
        let mut s_rng = make_rng(101);
        let mut client = EcJpake::new(EcJpakeRole::Client, b"123456").unwrap();
        let mut server = EcJpake::new(EcJpakeRole::Server, b"654321").unwrap();
        let mut c_r1 = [0u8; JPAKE_R1_LEN];
        let mut s_r1 = [0u8; JPAKE_R1_LEN];
        client.write_round1(&mut c_rng, &mut c_r1).unwrap();
        server.write_round1(&mut s_rng, &mut s_r1).unwrap();
        client.read_round1(&s_r1).unwrap();
        server.read_round1(&c_r1).unwrap();
        let mut c_r2 = [0u8; JPAKE_CLIENT_R2_LEN];
        let mut s_r2 = [0u8; JPAKE_SERVER_R2_LEN];
        client.write_round2(&mut c_rng, &mut c_r2).unwrap();
        server.write_round2(&mut s_rng, &mut s_r2).unwrap();
        client.read_round2(&s_r2).unwrap();
        server.read_round2(&c_r2).unwrap();
        assert_ne!(
            client.derive_secret().unwrap(),
            server.derive_secret().unwrap()
        );

        // Tampered R1 is rejected
        let mut bad_r1 = s_r1;
        bad_r1[10] ^= 1;
        let mut c2 = EcJpake::new(EcJpakeRole::Client, b"123456").unwrap();
        assert!(c2.read_round1(&bad_r1).is_err());

        // Tampered R2 is rejected
        let mut bad_r2 = s_r2;
        bad_r2[5] ^= 1;
        let mut c3 = EcJpake::new(EcJpakeRole::Client, b"123456").unwrap();
        let mut c3_r1 = [0u8; JPAKE_R1_LEN];
        c3.write_round1(&mut make_rng(200), &mut c3_r1).unwrap();
        c3.read_round1(&s_r1).unwrap();
        assert!(c3.read_round2(&bad_r2).is_err());

        // Stripped leading zero in r (31-byte r) is accepted
        let mut short_r_found = false;
        for seed in 0u64..10000 {
            let mut rng = make_rng(seed + 5000);
            let mut buf = [0u8; 32];
            rng(&mut buf);
            use p256::elliptic_curve::PrimeField;
            let opt = p256::Scalar::from_repr(buf.into());
            if !bool::from(opt.is_some()) {
                continue;
            }
            let s = opt.unwrap();
            if s == p256::Scalar::ZERO {
                continue;
            }
            let g = p256::ProjectivePoint::GENERATOR;
            let x = g * s;
            // Construct raw ZKP manually until r[0] == 0
            let mut vr = make_rng(seed + 99999);
            let mut vbuf = [0u8; 32];
            vr(&mut vbuf);
            let vopt = p256::Scalar::from_repr(vbuf.into());
            if !bool::from(vopt.is_some()) {
                continue;
            }
            let v = vopt.unwrap();
            if v == p256::Scalar::ZERO {
                continue;
            }
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            let g_enc: [u8; 65] = g
                .to_affine()
                .to_encoded_point(false)
                .as_bytes()
                .try_into()
                .unwrap();
            let x_enc: [u8; 65] = x
                .to_affine()
                .to_encoded_point(false)
                .as_bytes()
                .try_into()
                .unwrap();
            let v_pt = g * v;
            let v_enc: [u8; 65] = v_pt
                .to_affine()
                .to_encoded_point(false)
                .as_bytes()
                .try_into()
                .unwrap();
            let mut hasher = Sha256::new();
            hasher.update(65u32.to_be_bytes());
            hasher.update(g_enc);
            hasher.update(65u32.to_be_bytes());
            hasher.update(v_enc);
            hasher.update(65u32.to_be_bytes());
            hasher.update(x_enc);
            hasher.update(6u32.to_be_bytes());
            hasher.update(b"server");
            let digest: [u8; 32] = hasher.finalize().into();
            use p256::elliptic_curve::ops::Reduce;
            let h = <p256::Scalar as Reduce<p256::U256>>::reduce_bytes(&digest.into());
            let r = v - s * h;
            let r_bytes: [u8; 32] = r.to_bytes().into();
            if r_bytes[0] == 0 && r_bytes[1] != 0 {
                let mut zkp = alloc::vec::Vec::with_capacity(164);
                zkp.push(65);
                zkp.extend_from_slice(&x_enc);
                zkp.push(65);
                zkp.extend_from_slice(&v_enc);
                zkp.push(31);
                zkp.extend_from_slice(&r_bytes[1..]);
                let mut msg = zkp.clone();
                msg.extend_from_slice(&zkp);
                let mut cl = EcJpake::new(EcJpakeRole::Client, b"123456").unwrap();
                assert!(cl.read_round1(&msg).is_ok());
                short_r_found = true;
                break;
            }
        }
        assert!(short_r_found, "expected to find a 31-byte r vector");
    }
}
