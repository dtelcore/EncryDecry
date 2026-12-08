//! HKDF-SHA-512 key schedule from docs/netcon-v4.md section 6.
//!
//! `hkdf_extract` matches Python `hmac.new(salt, ikm, sha512)`, including an
//! empty salt, which HMAC pads to a block of zeros.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};

use crate::error::ProtocolError;
use crate::GATE_LEN;

type HmacSha512 = Hmac<Sha512>;

pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    let mut mac = HmacSha512::new_from_slice(salt).expect("HMAC-SHA-512 accepts every key length");
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

pub fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut block: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < length {
        let mut mac = HmacSha512::new_from_slice(prk).expect("HMAC-SHA-512 accepts every key length");
        mac.update(&block);
        mac.update(info);
        mac.update(&[counter]);
        block = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&block);
        counter = counter.checked_add(1).expect("HKDF counter exhausted");
    }
    out.truncate(length);
    out
}

pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    hkdf_expand(&hkdf_extract(salt, ikm), info, length)
}

pub fn gate_for(psk: &[u8], m1: &[u8], m2a: &[u8]) -> [u8; GATE_LEN] {
    let kgate = hkdf(psk, b"", b"netcon-v4 gate", 32);
    let mut mac = HmacSha512::new_from_slice(&kgate).expect("HMAC-SHA-512 accepts every key length");
    mac.update(m1);
    mac.update(m2a);
    let full = mac.finalize().into_bytes();
    let mut gate = [0u8; GATE_LEN];
    gate.copy_from_slice(&full[..GATE_LEN]);
    gate
}

/// Return `(th1, prk, kid)`.
pub fn schedule(ss: &[u8], m1: &[u8], m2a: &[u8], gate: &[u8]) -> Result<([u8; 64], [u8; 64], [u8; 32]), ProtocolError> {
    if ss.len() != 7 * 32 {
        return Err(ProtocolError::new("SS must be 224 bytes."));
    }
    let mut th1_input = Vec::with_capacity(14 + m1.len() + m2a.len() + gate.len());
    th1_input.extend_from_slice(b"netcon-v4 th1");
    th1_input.extend_from_slice(m1);
    th1_input.extend_from_slice(m2a);
    th1_input.extend_from_slice(gate);
    let th1 = sha512(&th1_input);
    let prk = hkdf_extract(&th1, ss);
    let kid_bytes = hkdf_expand(&prk, b"netcon-v4 identity", 32);
    let mut kid = [0u8; 32];
    kid.copy_from_slice(&kid_bytes);
    Ok((th1, prk, kid))
}

/// Return `(k_c2l, k_l2c)`.
pub fn traffic(prk: &[u8], m1: &[u8], m2: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut th2_input = Vec::with_capacity(14 + m1.len() + m2.len());
    th2_input.extend_from_slice(b"netcon-v4 th2");
    th2_input.extend_from_slice(m1);
    th2_input.extend_from_slice(m2);
    let th2 = sha512(&th2_input);
    let mut info = Vec::with_capacity(18 + th2.len());
    info.extend_from_slice(b"netcon-v4 traffic");
    info.extend_from_slice(&th2);
    let okm = hkdf_expand(prk, &info, 64);
    let mut c2l = [0u8; 32];
    let mut l2c = [0u8; 32];
    c2l.copy_from_slice(&okm[..32]);
    l2c.copy_from_slice(&okm[32..]);
    (c2l, l2c)
}
