//! Pure `#![no_std]` EC-JPAKE over NIST P-256 with SHA-256, matching the
//! RFC 8236 / mbedTLS TLS wire format used by Tandem pumps and `faketandem`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::PrimeField;
use p256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar, U256};
use sha2::{Digest, Sha256};

use crate::CryptoError;

/// Two Schnorr key shares and proofs (165 bytes each).
pub const JPAKE_R1_LEN: usize = 330;
/// TLS named-curve header (`03 00 17`) plus one key share and proof.
pub const JPAKE_SERVER_R2_LEN: usize = 168;
/// One key share and proof.
pub const JPAKE_CLIENT_R2_LEN: usize = 165;

const ZKP_FIXED_LEN: usize = 165;
const TLS_P256_HEADER: [u8; 3] = [0x03, 0x00, 0x17];
const SCALAR_TRIES: usize = 64;

/// Role in the EC-JPAKE exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcJpakeRole {
    Client,
    Server,
}

impl EcJpakeRole {
    fn my_id(self) -> &'static [u8] {
        match self {
            Self::Client => b"client",
            Self::Server => b"server",
        }
    }

    fn peer_id(self) -> &'static [u8] {
        match self {
            Self::Client => b"server",
            Self::Server => b"client",
        }
    }
}

/// One side of a P-256 / SHA-256 EC-JPAKE exchange.
pub struct EcJpake {
    role: EcJpakeRole,
    s: Scalar,
    x1: Scalar,
    x2: Scalar,
    big_x1: ProjectivePoint,
    big_x2: ProjectivePoint,
    big_x3: ProjectivePoint,
    big_x4: ProjectivePoint,
    big_b: ProjectivePoint,
    has_r1_out: bool,
    has_r1_in: bool,
    has_r2_in: bool,
}

fn secret_to_scalar(secret: &[u8]) -> Result<Scalar, CryptoError> {
    if secret.is_empty() {
        return Err(CryptoError);
    }
    let two56 = Scalar::from(256u64);
    let mut acc = Scalar::ZERO;
    for &b in secret {
        acc = acc * two56 + Scalar::from(u64::from(b));
    }
    if acc == Scalar::ZERO {
        return Err(CryptoError);
    }
    Ok(acc)
}

fn random_nonzero_scalar(rng: &mut dyn FnMut(&mut [u8])) -> Result<Scalar, CryptoError> {
    let mut buf = [0u8; 32];
    for _ in 0..SCALAR_TRIES {
        rng(&mut buf);
        let opt = Scalar::from_repr(buf.into());
        if bool::from(opt.is_some()) {
            let s = opt.unwrap();
            if s != Scalar::ZERO {
                return Ok(s);
            }
        }
    }
    Err(CryptoError)
}

fn encode_point(pt: &ProjectivePoint) -> Result<[u8; 65], CryptoError> {
    if bool::from(pt.is_identity()) {
        return Err(CryptoError);
    }
    let affine = pt.to_affine();
    let enc = affine.to_encoded_point(false);
    enc.as_bytes().try_into().map_err(|_| CryptoError)
}

fn decode_point(bytes: &[u8]) -> Result<ProjectivePoint, CryptoError> {
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(CryptoError);
    }
    let ep = EncodedPoint::from_bytes(bytes).map_err(|_| CryptoError)?;
    let affine: Option<AffinePoint> = AffinePoint::from_encoded_point(&ep).into();
    let affine = affine.ok_or(CryptoError)?;
    let pt = ProjectivePoint::from(affine);
    if bool::from(pt.is_identity()) {
        return Err(CryptoError);
    }
    Ok(pt)
}

fn zkp_hash(g: &[u8; 65], v: &[u8; 65], x: &[u8; 65], id: &[u8]) -> Scalar {
    let mut h = Sha256::new();
    h.update(65u32.to_be_bytes());
    h.update(g);
    h.update(65u32.to_be_bytes());
    h.update(v);
    h.update(65u32.to_be_bytes());
    h.update(x);
    h.update((id.len() as u32).to_be_bytes());
    h.update(id);
    let digest: [u8; 32] = h.finalize().into();
    <Scalar as Reduce<U256>>::reduce_bytes(&digest.into())
}

fn write_zkp(
    g: &ProjectivePoint,
    x: &Scalar,
    big_x: &ProjectivePoint,
    id: &[u8],
    rng: &mut dyn FnMut(&mut [u8]),
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if out.len() < ZKP_FIXED_LEN {
        return Err(CryptoError);
    }
    let g_enc = encode_point(g)?;
    let x_enc = encode_point(big_x)?;
    for _ in 0..SCALAR_TRIES {
        let v = random_nonzero_scalar(rng)?;
        let big_v = *g * v;
        let v_enc = encode_point(&big_v)?;
        let h = zkp_hash(&g_enc, &v_enc, &x_enc, id);
        let r = v - *x * h;
        let r_bytes: [u8; 32] = r.to_bytes().into();
        if r_bytes[0] == 0 {
            continue;
        }
        out[0] = 65;
        out[1..66].copy_from_slice(&x_enc);
        out[66] = 65;
        out[67..132].copy_from_slice(&v_enc);
        out[132] = 32;
        out[133..165].copy_from_slice(&r_bytes);
        return Ok(());
    }
    Err(CryptoError)
}

fn read_zkp<'a>(
    g: &ProjectivePoint,
    id: &[u8],
    input: &'a [u8],
) -> Result<(ProjectivePoint, &'a [u8]), CryptoError> {
    if input.len() < 1 + 65 + 1 + 65 + 1 + 1 {
        return Err(CryptoError);
    }
    if input[0] != 65 || input[66] != 65 {
        return Err(CryptoError);
    }
    let x_enc: [u8; 65] = input[1..66].try_into().map_err(|_| CryptoError)?;
    let v_enc: [u8; 65] = input[67..132].try_into().map_err(|_| CryptoError)?;
    let r_len = usize::from(input[132]);
    if r_len == 0 || r_len > 32 || input.len() < 133 + r_len {
        return Err(CryptoError);
    }
    let mut r_be = [0u8; 32];
    r_be[32 - r_len..].copy_from_slice(&input[133..133 + r_len]);
    let r_opt = Scalar::from_repr(r_be.into());
    if !bool::from(r_opt.is_some()) {
        return Err(CryptoError);
    }
    let r = r_opt.unwrap();
    if r == Scalar::ZERO {
        return Err(CryptoError);
    }

    let big_x = decode_point(&x_enc)?;
    let big_v = decode_point(&v_enc)?;
    let g_enc = encode_point(g)?;
    let h = zkp_hash(&g_enc, &v_enc, &x_enc, id);
    let check = *g * r + big_x * h;
    if check != big_v {
        return Err(CryptoError);
    }
    Ok((big_x, &input[133 + r_len..]))
}

impl EcJpake {
    /// Start a new EC-JPAKE exchange with the given role and shared secret.
    pub fn new(role: EcJpakeRole, secret: &[u8]) -> Result<Self, CryptoError> {
        let s = secret_to_scalar(secret)?;
        Ok(Self {
            role,
            s,
            x1: Scalar::ZERO,
            x2: Scalar::ZERO,
            big_x1: ProjectivePoint::IDENTITY,
            big_x2: ProjectivePoint::IDENTITY,
            big_x3: ProjectivePoint::IDENTITY,
            big_x4: ProjectivePoint::IDENTITY,
            big_b: ProjectivePoint::IDENTITY,
            has_r1_out: false,
            has_r1_in: false,
            has_r2_in: false,
        })
    }

    /// Generate and encode round 1 (always exactly 330 bytes).
    pub fn write_round1(
        &mut self,
        rng: &mut dyn FnMut(&mut [u8]),
        out: &mut [u8; JPAKE_R1_LEN],
    ) -> Result<(), CryptoError> {
        let g = ProjectivePoint::GENERATOR;
        let x1 = random_nonzero_scalar(rng)?;
        let x2 = random_nonzero_scalar(rng)?;
        let big_x1 = g * x1;
        let big_x2 = g * x2;
        write_zkp(
            &g,
            &x1,
            &big_x1,
            self.role.my_id(),
            rng,
            &mut out[..ZKP_FIXED_LEN],
        )?;
        write_zkp(
            &g,
            &x2,
            &big_x2,
            self.role.my_id(),
            rng,
            &mut out[ZKP_FIXED_LEN..],
        )?;
        self.x1 = x1;
        self.x2 = x2;
        self.big_x1 = big_x1;
        self.big_x2 = big_x2;
        self.has_r1_out = true;
        Ok(())
    }

    /// Decode and verify peer round 1 (accepts stripped leading zeros on `r`).
    pub fn read_round1(&mut self, input: &[u8]) -> Result<(), CryptoError> {
        let g = ProjectivePoint::GENERATOR;
        let (x3, rest) = read_zkp(&g, self.role.peer_id(), input)?;
        let (x4, rest) = read_zkp(&g, self.role.peer_id(), rest)?;
        if !rest.is_empty() {
            return Err(CryptoError);
        }
        self.big_x3 = x3;
        self.big_x4 = x4;
        self.has_r1_in = true;
        Ok(())
    }

    /// Generate and encode round 2 (168 bytes for server, 165 bytes for client).
    pub fn write_round2(
        &self,
        rng: &mut dyn FnMut(&mut [u8]),
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if !self.has_r1_out || !self.has_r1_in {
            return Err(CryptoError);
        }
        let g_a = self.big_x1 + self.big_x3 + self.big_x4;
        if bool::from(g_a.is_identity()) {
            return Err(CryptoError);
        }
        let x2s = self.x2 * self.s;
        let big_a = g_a * x2s;
        let offset = if self.role == EcJpakeRole::Server {
            if out.len() < JPAKE_SERVER_R2_LEN {
                return Err(CryptoError);
            }
            out[..3].copy_from_slice(&TLS_P256_HEADER);
            3
        } else {
            if out.len() < JPAKE_CLIENT_R2_LEN {
                return Err(CryptoError);
            }
            0
        };
        write_zkp(
            &g_a,
            &x2s,
            &big_a,
            self.role.my_id(),
            rng,
            &mut out[offset..offset + ZKP_FIXED_LEN],
        )?;
        Ok(offset + ZKP_FIXED_LEN)
    }

    /// Decode and verify peer round 2 (accepts stripped leading zeros on `r`).
    pub fn read_round2(&mut self, mut input: &[u8]) -> Result<(), CryptoError> {
        if !self.has_r1_out || !self.has_r1_in {
            return Err(CryptoError);
        }
        if self.role == EcJpakeRole::Client {
            if input.len() < 3 || input[..3] != TLS_P256_HEADER {
                return Err(CryptoError);
            }
            input = &input[3..];
        }
        let g_b = self.big_x1 + self.big_x2 + self.big_x3;
        if bool::from(g_b.is_identity()) {
            return Err(CryptoError);
        }
        let (big_b, rest) = read_zkp(&g_b, self.role.peer_id(), input)?;
        if !rest.is_empty() {
            return Err(CryptoError);
        }
        self.big_b = big_b;
        self.has_r2_in = true;
        Ok(())
    }

    /// Derive the 32-byte shared secret `SHA-256(K.x)`.
    pub fn derive_secret(&self) -> Result<[u8; 32], CryptoError> {
        if !self.has_r2_in {
            return Err(CryptoError);
        }
        let x2s = self.x2 * self.s;
        let k = (self.big_b - self.big_x4 * x2s) * self.x2;
        let k_enc = encode_point(&k)?;
        let mut h = Sha256::new();
        h.update(&k_enc[1..33]);
        Ok(h.finalize().into())
    }
}
