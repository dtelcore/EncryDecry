use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use getrandom::getrandom;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::ProtocolError;
use crate::kdf::sha512;
use crate::{CSEC_LEN, ED_LEN, FP_LEN, KEM_DK, LSEC_LEN, LPUB_LEN, MCE_SK, PSK_LEN, X_LEN};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ListenerSecret {
    pub x_sec: Vec<u8>,
    pub k_dk: Vec<u8>,
    pub m_sec: Vec<u8>,
    pub fp: Vec<u8>,
}

impl ListenerSecret {
    pub fn encode(&self) -> String {
        let mut raw = Vec::with_capacity(LSEC_LEN);
        raw.extend_from_slice(&self.x_sec);
        raw.extend_from_slice(&self.k_dk);
        raw.extend_from_slice(&self.m_sec);
        raw.extend_from_slice(&self.fp);
        format!("nls4.{}", URL_SAFE_NO_PAD.encode(raw))
    }

    pub fn decode(text: &str) -> Result<Self, ProtocolError> {
        let raw = decode_marked(text, "nls4.", LSEC_LEN, "listener secret key")?;
        let at = X_LEN + KEM_DK;
        Ok(Self {
            x_sec: raw[..X_LEN].to_vec(),
            k_dk: raw[X_LEN..at].to_vec(),
            m_sec: raw[at..at + MCE_SK].to_vec(),
            fp: raw[at + MCE_SK..].to_vec(),
        })
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ConnectorSecret {
    pub e_sec: Vec<u8>,
    pub d_sec: Vec<u8>,
    pub d_pub: Vec<u8>,
}

impl ConnectorSecret {
    pub fn public_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = crate::kem::ed25519_public(&self.e_sec)?;
        out.extend_from_slice(&self.d_pub);
        Ok(out)
    }

    pub fn encode(&self) -> String {
        let mut raw = Vec::with_capacity(CSEC_LEN);
        raw.extend_from_slice(&self.e_sec);
        raw.extend_from_slice(&self.d_sec);
        raw.extend_from_slice(&self.d_pub);
        format!("ncs4.{}", URL_SAFE_NO_PAD.encode(raw))
    }

    pub fn decode(text: &str) -> Result<Self, ProtocolError> {
        let raw = decode_marked(text, "ncs4.", CSEC_LEN, "connector secret key")?;
        let d_at = ED_LEN + crate::DSA_SK;
        Ok(Self {
            e_sec: raw[..ED_LEN].to_vec(),
            d_sec: raw[ED_LEN..d_at].to_vec(),
            d_pub: raw[d_at..].to_vec(),
        })
    }
}

pub fn encode_listener_public(lpub: &[u8]) -> Result<String, ProtocolError> {
    if lpub.len() != LPUB_LEN {
        return Err(ProtocolError::new("A listener public key is 1046592 bytes."));
    }
    Ok(format!("nl4.{}", URL_SAFE_NO_PAD.encode(lpub)))
}

pub fn decode_listener_public(text: &str) -> Result<Vec<u8>, ProtocolError> {
    decode_marked(text, "nl4.", LPUB_LEN, "listener public key")
}

pub fn encode_connector_public(cpub: &[u8]) -> String {
    format!("nc4.{}", URL_SAFE_NO_PAD.encode(cpub))
}

pub fn listener_fingerprint(lpub: &[u8]) -> Vec<u8> {
    let mut input = b"netcon-v4 listener".to_vec();
    input.extend_from_slice(lpub);
    sha512(&input)[..FP_LEN].to_vec()
}

pub fn connector_fingerprint(cpub: &[u8]) -> Vec<u8> {
    let mut input = b"netcon-v4 connector".to_vec();
    input.extend_from_slice(cpub);
    sha512(&input)[..FP_LEN].to_vec()
}

pub fn show_fingerprint(prefix: &str, fp: &[u8]) -> String {
    format!("{prefix}:{}", STANDARD_NO_PAD.encode(fp))
}

pub fn parse_fingerprint(prefix: &str, text: &str) -> Result<Vec<u8>, ProtocolError> {
    let mark = format!("{prefix}:");
    if !text.starts_with(&mark) {
        return Err(ProtocolError::new(format!("A fingerprint must start with {mark}")));
    }
    let body = &text[mark.len()..];
    let pad = (4 - body.len() % 4) % 4;
    let mut padded = body.to_string();
    padded.extend(std::iter::repeat('=').take(pad));
    let fp = STANDARD
        .decode(padded)
        .map_err(|_| ProtocolError::new(format!("{text} is not a fingerprint.")))?;
    if fp.len() != FP_LEN {
        return Err(ProtocolError::new(format!("{text} is not a fingerprint.")));
    }
    Ok(fp)
}

pub fn parse_psk(text: &str) -> Result<Vec<u8>, ProtocolError> {
    let value = text.trim();
    let hex_ok = value.len() == 2 * PSK_LEN
        && value.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex_ok {
        return Err(ProtocolError::new(
            "The shared key must be exactly 64 hexadecimal characters. Make one with genpsk.",
        ));
    }
    Ok(unhex(value).expect("hex digits were checked"))
}

pub fn new_psk() -> Result<String, ProtocolError> {
    let mut raw = vec![0u8; PSK_LEN];
    fill_random(&mut raw)?;
    Ok(hex_encode(&raw))
}

pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), ProtocolError> {
    getrandom(buf).map_err(|_| ProtocolError::new("OS randomness failed."))
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn decode_marked(text: &str, mark: &str, length: usize, label: &str) -> Result<Vec<u8>, ProtocolError> {
    let value = text.trim();
    if !value.starts_with(mark) {
        return Err(ProtocolError::new(format!("This is not a {label}.")));
    }
    let body = &value[mark.len()..];
    let pad = (4 - body.len() % 4) % 4;
    let mut padded = body.to_string();
    padded.extend(std::iter::repeat('=').take(pad));
    let raw = URL_SAFE
        .decode(padded)
        .map_err(|_| ProtocolError::new(format!("This is not a {label}.")))?;
    if raw.len() != length {
        return Err(ProtocolError::new(format!("This is not a {label}.")));
    }
    Ok(raw)
}
