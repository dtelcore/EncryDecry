use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use getrandom::getrandom;
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::error::HybridError;

const PK_MARK: &str = "pk1.";
const SK_MARK: &str = "sk1.";
pub const MLKEM_PK: usize = 1184;
pub const MLKEM_SK: usize = 2400;
#[allow(dead_code)]
pub const MLKEM_CT: usize = 1088;
const X_LEN: usize = 32;
const PREVIEW: usize = 24;
const WRAP_INFO: &[u8] = b"encrydecry-seed-wrap-v1";
const RATCHET_INFO: &[u8] = b"encrydecry-psk-ratchet-v1";

pub struct Encapsulation {
    pub ss_pq: [u8; 32],
    pub ss_ecdh: [u8; 32],
    pub mlkem_ct: Vec<u8>,
    pub eph_public: [u8; 32],
    pub wrapped_seed: Vec<u8>,
    pub preview: Vec<u16>,
}

pub struct RecordedKem {
    pub mlkem_ct: Vec<u8>,
    pub ss_pq: [u8; 32],
    pub eph_sk: [u8; 32],
    pub wrap_nonce: [u8; 12],
}

#[allow(dead_code)]
pub fn assert_mlkem_sizes() {
    assert_eq!(MlKem768PublicKey::len(), MLKEM_PK);
    assert_eq!(MlKem768PrivateKey::len(), MLKEM_SK);
    assert_eq!(MlKem768Ciphertext::len(), MLKEM_CT);
}

pub fn generate_keypair() -> Result<(String, String), HybridError> {
    let mut seed = [0u8; 64];
    fill(&mut seed)?;
    let pair = mlkem768::generate_key_pair(seed);
    seed.zeroize();
    let mut x_secret = [0u8; 32];
    fill(&mut x_secret)?;
    let x_public = PublicKey::from(&StaticSecret::from(x_secret)).to_bytes();
    let mut public_raw = pair.public_key().as_ref().to_vec();
    public_raw.extend_from_slice(&x_public);
    let mut private_raw = pair.private_key().as_slice().to_vec();
    private_raw.extend_from_slice(&x_secret);
    x_secret.zeroize();
    Ok((format!("{PK_MARK}{}", b64(&public_raw)), format!("{SK_MARK}{}", b64(&private_raw))))
}

pub fn generate_shared_key() -> Result<String, HybridError> {
    let mut raw = [0u8; 32];
    fill(&mut raw)?;
    Ok(hex_encode(&raw))
}

pub fn ratchet_shared_key(shared_key: &str) -> Result<String, HybridError> {
    let raw = parse_shared_key(shared_key)?;
    let next = hkdf(&raw, None, RATCHET_INFO)?;
    Ok(hex_encode(&next))
}

pub fn parse_shared_key(shared_key: &str) -> Result<[u8; 32], HybridError> {
    let text = shared_key.trim();
    if text.is_empty() {
        return Err(HybridError::new("Shared key is required."));
    }
    if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let raw = unhex(text).ok_or_else(|| HybridError::new("Shared key is required."))?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    use sha2::{Digest, Sha256 as Sha};
    let digest = Sha::digest(text.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

#[allow(dead_code)]
pub fn encapsulate_seed(public_key: &str, seed: &[u8], salt: &[u8]) -> Result<Encapsulation, HybridError> {
    encapsulate_seed_recorded(public_key, seed, salt, None)
}

pub fn encapsulate_seed_recorded(
    public_key: &str,
    seed: &[u8],
    salt: &[u8],
    recorded: Option<&RecordedKem>,
) -> Result<Encapsulation, HybridError> {
    if seed.len() != 32 {
        return Err(HybridError::new("The seed must be 32 bytes."));
    }
    if salt.len() != 32 {
        return Err(HybridError::new("The salt must be 32 bytes."));
    }
    let (mlkem_pk, x_pk) = parse_public(public_key)?;
    let (mlkem_ct, ss_pq, eph_public, eph_secret) = match recorded {
        Some(coins) => {
            let public = PublicKey::from(&StaticSecret::from(coins.eph_sk)).to_bytes();
            (coins.mlkem_ct.clone(), coins.ss_pq, public, coins.eph_sk)
        }
        None => {
            let pk = MlKem768PublicKey::try_from(mlkem_pk.as_slice())
                .map_err(|_| HybridError::new("Public key is not a hybrid ML-KEM-768 key."))?;
            if !mlkem768::validate_public_key(&pk) {
                return Err(HybridError::new("Public key is not a hybrid ML-KEM-768 key."));
            }
            let mut coins = [0u8; 32];
            fill(&mut coins)?;
            let (ct, ss) = mlkem768::encapsulate(&pk, coins);
            coins.zeroize();
            let mut eph_secret = [0u8; 32];
            fill(&mut eph_secret)?;
            let eph_public = PublicKey::from(&StaticSecret::from(eph_secret)).to_bytes();
            (ct.as_ref().to_vec(), shared32(ss), eph_public, eph_secret)
        }
    };
    let ss_ecdh = StaticSecret::from(eph_secret).diffie_hellman(&PublicKey::from(x_pk)).to_bytes();
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(&ss_pq);
    ikm.extend_from_slice(&ss_ecdh);
    let wrapped = seal_seed(&ikm, salt, seed, recorded.map(|coins| coins.wrap_nonce))?;
    ikm.zeroize();
    let preview = ciphertext_preview(&mlkem_ct);
    Ok(Encapsulation { ss_pq, ss_ecdh, mlkem_ct, eph_public, wrapped_seed: wrapped, preview })
}

pub fn decapsulate_mlkem(secret: &[u8], ciphertext: &[u8]) -> Result<[u8; 32], HybridError> {
    let sk = MlKem768PrivateKey::try_from(secret).map_err(|_| HybridError::new("These keys do not open this ciphertext."))?;
    let ct = MlKem768Ciphertext::try_from(ciphertext).map_err(|_| HybridError::new("These keys do not open this ciphertext."))?;
    Ok(shared32(mlkem768::decapsulate(&sk, &ct)))
}

pub fn decapsulate_seed(
    private_key: &str,
    mlkem_ct: &[u8],
    eph_public: &[u8],
    wrapped_seed: &[u8],
    salt: &[u8],
) -> Result<([u8; 32], [u8; 32], [u8; 32]), HybridError> {
    let (mlkem_sk, x_sk) = parse_private(private_key)?;
    if eph_public.len() != X_LEN || salt.len() != 32 {
        return Err(HybridError::new("These keys do not open this ciphertext."));
    }
    let sk = MlKem768PrivateKey::try_from(mlkem_sk.as_slice())
        .map_err(|_| HybridError::new("These keys do not open this ciphertext."))?;
    let ct = MlKem768Ciphertext::try_from(mlkem_ct)
        .map_err(|_| HybridError::new("These keys do not open this ciphertext."))?;
    let ss_pq = shared32(mlkem768::decapsulate(&sk, &ct));
    let eph: [u8; 32] = eph_public
        .try_into()
        .map_err(|_| HybridError::new("These keys do not open this ciphertext."))?;
    let ss_ecdh = StaticSecret::from(x_sk).diffie_hellman(&PublicKey::from(eph)).to_bytes();
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(&ss_pq);
    ikm.extend_from_slice(&ss_ecdh);
    let seed = open_seed(&ikm, salt, wrapped_seed).map_err(|_| HybridError::new("These keys do not open this ciphertext."))?;
    ikm.zeroize();
    Ok((ss_pq, ss_ecdh, seed))
}

pub fn ciphertext_preview(ciphertext: &[u8]) -> Vec<u16> {
    let needed = PREVIEW * 12;
    let width = (needed + 7) / 8;
    let blob = &ciphertext[..ciphertext.len().min(width)];
    let mut window = vec![0u8; width];
    window[width - blob.len()..].copy_from_slice(blob);
    let extra = width * 8 - needed;
    if extra > 0 {
        let mut carry = 0u16;
        for byte in window.iter_mut().rev() {
            let next = u16::from(*byte);
            *byte = ((next >> extra) | carry) as u8;
            carry = (next & ((1 << extra) - 1)) << (8 - extra);
        }
    }
    let mut values = Vec::with_capacity(PREVIEW);
    let mut acc = 0u32;
    let mut have = 0;
    for byte in &window[..width - extra.div_ceil(8).min(width)] {
        acc = (acc << 8) | u32::from(*byte);
        have += 8;
        while have >= 12 && values.len() < PREVIEW {
            have -= 12;
            values.push(((acc >> have) & 0xFFF) as u16);
            acc &= (1 << have) - 1;
        }
    }
    values.resize(PREVIEW, 0);
    values
}

pub fn hkdf(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Result<[u8; 32], HybridError> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).map_err(|_| HybridError::new("HKDF expand failed."))?;
    Ok(out)
}

fn seal_seed(ikm: &[u8], salt: &[u8], seed: &[u8], nonce: Option<[u8; 12]>) -> Result<Vec<u8>, HybridError> {
    let key = hkdf(ikm, Some(salt), WRAP_INFO)?;
    let mut nonce_bytes = [0u8; 12];
    if let Some(given) = nonce {
        nonce_bytes = given;
    } else {
        fill(&mut nonce_bytes)?;
    }
    let cipher = Aes256Gcm::new((&key).into());
    let body = cipher
        .encrypt(&Nonce::from(nonce_bytes), Payload { msg: seed, aad: salt })
        .map_err(|_| HybridError::new("The seed could not be wrapped."))?;
    let mut wrapped = nonce_bytes.to_vec();
    wrapped.extend_from_slice(&body);
    Ok(wrapped)
}

fn open_seed(ikm: &[u8], salt: &[u8], wrapped: &[u8]) -> Result<[u8; 32], HybridError> {
    if wrapped.len() < 12 + 16 {
        return Err(HybridError::new("These keys do not open this ciphertext."));
    }
    let key = hkdf(ikm, Some(salt), WRAP_INFO)?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&wrapped[..12]);
    let cipher = Aes256Gcm::new((&key).into());
    let seed = cipher
        .decrypt(&Nonce::from(nonce), Payload { msg: &wrapped[12..], aad: salt })
        .map_err(|_| HybridError::new("These keys do not open this ciphertext."))?;
    seed.try_into().map_err(|_| HybridError::new("These keys do not open this ciphertext."))
}

pub fn parse_public(public_key: &str) -> Result<(Vec<u8>, [u8; 32]), HybridError> {
    let raw = decode_marked(public_key, PK_MARK, "Public key")?;
    if raw.len() != MLKEM_PK + X_LEN {
        return Err(HybridError::new("Public key is not a hybrid ML-KEM-768 key."));
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(&raw[MLKEM_PK..]);
    Ok((raw[..MLKEM_PK].to_vec(), x))
}

pub fn parse_private(private_key: &str) -> Result<(Vec<u8>, [u8; 32]), HybridError> {
    let text = private_key.trim();
    if text.is_empty() {
        return Err(HybridError::new("Private key is required."));
    }
    let raw = decode_marked(text, SK_MARK, "Private key")?;
    if raw.len() != MLKEM_SK + X_LEN {
        return Err(HybridError::new("Private key is not a hybrid ML-KEM-768 key."));
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(&raw[MLKEM_SK..]);
    Ok((raw[..MLKEM_SK].to_vec(), x))
}

pub fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn unb64(text: &str) -> Result<Vec<u8>, HybridError> {
    let pad = (4 - text.len() % 4) % 4;
    let mut padded = text.to_string();
    padded.extend(std::iter::repeat('=').take(pad));
    URL_SAFE.decode(padded).map_err(|_| HybridError::new("Ciphertext bundle is not valid."))
}

fn decode_marked(text: &str, mark: &str, label: &str) -> Result<Vec<u8>, HybridError> {
    let stripped = text.trim();
    if stripped.is_empty() {
        return Err(HybridError::new(format!("{label} is required.")));
    }
    if !stripped.starts_with(mark) {
        return Err(HybridError::new(format!("{label} is not a hybrid ML-KEM-768 key.")));
    }
    unb64(&stripped[mark.len()..]).map_err(|_| HybridError::new(format!("{label} is not a hybrid ML-KEM-768 key.")))
}

fn fill(buf: &mut [u8]) -> Result<(), HybridError> {
    getrandom(buf).map_err(|_| HybridError::new("OS randomness failed."))
}

fn shared32(ss: impl AsRef<[u8]>) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&ss.as_ref()[..32]);
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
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
