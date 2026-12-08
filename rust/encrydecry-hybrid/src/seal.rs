use std::time::Instant;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::HybridError;
use crate::kem::{self, RecordedKem};

pub const SEED_LEN: usize = 32;
pub const BUNDLE_VERSION: u64 = 3;
pub const FILE_MAGIC: &[u8; 4] = b"EDHY";
pub const FILE_VERSION: u8 = 2;
const INFO: &[u8] = b"encrydecry-hybrid-aead-v3|";
const FILE_INFO: &[u8] = b"encrydecry-file-aead-v2|";
const HEADER_LIMIT: usize = 65_536;

#[derive(Clone, Debug)]
pub struct HybridRun {
    pub message: String,
    pub recovered_text: String,
    pub matched: bool,
    pub note: String,
    pub readable: bool,
    pub opened: bool,
    pub bundle_json: String,
    pub elapsed_ms: f64,
    pub seed_fp: String,
    pub salt_fp: String,
    pub psk_fp: String,
    pub session_fp: String,
    pub nonce_hex: String,
    pub tag_hex: String,
    pub kem_preview: Vec<u16>,
}

pub struct RecordedSeal {
    pub seed: [u8; 32],
    pub salt: [u8; 32],
    pub message_nonce: [u8; 12],
    pub kem: RecordedKem,
}

pub fn example_keys() -> Result<(String, String, String, String), HybridError> {
    let (public, private) = kem::generate_keypair()?;
    Ok((public, private, kem::generate_shared_key()?, "hi".to_string()))
}

pub fn seal_message(message: &str, public_key: &str, shared_key: &str) -> Result<HybridRun, HybridError> {
    let started = Instant::now();
    let parts = seal_plain(message.as_bytes(), public_key, shared_key, INFO, b"", None)?;
    Ok(run(
        message,
        "",
        true,
        "Encrypted.",
        false,
        dump_bundle(&parts.bundle),
        started.elapsed().as_secs_f64() * 1000.0,
        &parts,
    ))
}

pub fn seal_message_recorded(
    message: &str,
    public_key: &str,
    shared_key: &str,
    recorded: &RecordedSeal,
) -> Result<HybridRun, HybridError> {
    let started = Instant::now();
    let parts = seal_plain(message.as_bytes(), public_key, shared_key, INFO, b"", Some(recorded))?;
    Ok(run(
        message,
        "",
        true,
        "Encrypted.",
        false,
        dump_bundle(&parts.bundle),
        started.elapsed().as_secs_f64() * 1000.0,
        &parts,
    ))
}

pub fn open_bundle(
    bundle_text: &str,
    public_key: &str,
    private_key: &str,
    shared_key: &str,
) -> Result<HybridRun, HybridError> {
    let started = Instant::now();
    let parts = open_plain(bundle_text, public_key, private_key, shared_key, INFO, b"")?;
    let text = String::from_utf8(parts.plain.clone()).map_err(|_| HybridError::new("These keys do not open this ciphertext."))?;
    let note = if text.is_empty() {
        "Recovered an empty message.".to_string()
    } else {
        format!("Recovered the text {text}.")
    };
    Ok(run(
        &text,
        &text,
        true,
        &note,
        true,
        bundle_text.to_string(),
        started.elapsed().as_secs_f64() * 1000.0,
        &parts,
    ))
}

pub fn run_experiment(
    public_key: &str,
    private_key: &str,
    shared_key: &str,
    message: &str,
) -> Result<HybridRun, HybridError> {
    let sealed = seal_message(message, public_key, shared_key)?;
    let opened = open_bundle(&sealed.bundle_json, public_key, private_key, shared_key)?;
    let matched = opened.recovered_text == message;
    Ok(HybridRun {
        message: message.to_string(),
        recovered_text: opened.recovered_text.clone(),
        matched,
        note: if matched { opened.note } else { "The recovered text does not match.".to_string() },
        readable: true,
        opened: true,
        bundle_json: sealed.bundle_json,
        elapsed_ms: sealed.elapsed_ms + opened.elapsed_ms,
        seed_fp: opened.seed_fp,
        salt_fp: opened.salt_fp,
        psk_fp: opened.psk_fp,
        session_fp: opened.session_fp,
        nonce_hex: opened.nonce_hex,
        tag_hex: opened.tag_hex,
        kem_preview: opened.kem_preview,
    })
}

pub fn seal_file(plain: &[u8], name: &str, public_key: &str, shared_key: &str) -> Result<Vec<u8>, HybridError> {
    seal_file_recorded(plain, name, public_key, shared_key, None)
}

pub fn seal_file_recorded(
    plain: &[u8],
    name: &str,
    public_key: &str,
    shared_key: &str,
    recorded: Option<&RecordedSeal>,
) -> Result<Vec<u8>, HybridError> {
    let extra = file_extra(name);
    let parts = seal_plain(plain, public_key, shared_key, FILE_INFO, &extra, recorded)?;
    let header = FileHeader {
        v: FILE_VERSION,
        name: name.to_string(),
        public_key: public_key.to_string(),
        salt: parts.bundle.salt.clone(),
        mlkem_ct: parts.bundle.mlkem_ct.clone(),
        eph_x25519: parts.bundle.eph_x25519.clone(),
        wrapped_seed: parts.bundle.wrapped_seed.clone(),
        nonce: parts.bundle.nonce.clone(),
        tag: parts.bundle.tag.clone(),
    };
    let header_bytes = serde_json::to_vec(&header).map_err(|_| HybridError::new("This file is not an EncryDecry file."))?;
    let ciphertext = kem::unb64(&parts.bundle.ct)?;
    let mut blob = Vec::with_capacity(9 + header_bytes.len() + ciphertext.len());
    blob.extend_from_slice(FILE_MAGIC);
    blob.push(FILE_VERSION);
    blob.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    blob.extend_from_slice(&header_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

pub fn open_file(blob: &[u8], private_key: &str, shared_key: &str) -> Result<(Vec<u8>, String), HybridError> {
    let (header, ciphertext) = read_container(blob)?;
    let name = header
        .get("name")
        .and_then(|value| value.as_str())
        .ok_or_else(|| HybridError::new("This file is not an EncryDecry file."))?;
    let public_key = header
        .get("public_key")
        .and_then(|value| value.as_str())
        .ok_or_else(|| HybridError::new("This file is not an EncryDecry file."))?;
    let bundle = json!({
        "v": BUNDLE_VERSION,
        "salt": header["salt"],
        "mlkem_ct": header["mlkem_ct"],
        "eph_x25519": header["eph_x25519"],
        "wrapped_seed": header["wrapped_seed"],
        "nonce": header["nonce"],
        "ct": kem::b64(&ciphertext),
        "tag": header["tag"],
    });
    let text = serde_json::to_string(&bundle).map_err(|_| HybridError::new("This file is not an EncryDecry file."))?;
    let extra = file_extra(name);
    let parts = open_plain(&text, public_key, private_key, shared_key, FILE_INFO, &extra)?;
    Ok((parts.plain, name.to_string()))
}

struct Parts {
    bundle: Bundle,
    plain: Vec<u8>,
    seed: [u8; 32],
    salt: [u8; 32],
    psk: [u8; 32],
    session: [u8; 32],
    nonce: [u8; 12],
    tag: [u8; 16],
    preview: Vec<u16>,
}

#[derive(Clone, Serialize)]
struct Bundle {
    v: u64,
    salt: String,
    mlkem_ct: String,
    eph_x25519: String,
    wrapped_seed: String,
    nonce: String,
    ct: String,
    tag: String,
}

#[derive(Serialize)]
struct FileHeader {
    v: u8,
    name: String,
    public_key: String,
    salt: String,
    mlkem_ct: String,
    eph_x25519: String,
    wrapped_seed: String,
    nonce: String,
    tag: String,
}

fn seal_plain(
    plain: &[u8],
    public_key: &str,
    shared_key: &str,
    info: &[u8],
    extra: &[u8],
    recorded: Option<&RecordedSeal>,
) -> Result<Parts, HybridError> {
    let psk = kem::parse_shared_key(shared_key)?;
    let (seed, salt, message_nonce, kem_coins) = match recorded {
        Some(coins) => (coins.seed, coins.salt, coins.message_nonce, Some(&coins.kem)),
        None => {
            let mut seed = [0u8; 32];
            let mut salt = [0u8; 32];
            let mut nonce = [0u8; 12];
            getrandom::getrandom(&mut seed).map_err(|_| HybridError::new("OS randomness failed."))?;
            getrandom::getrandom(&mut salt).map_err(|_| HybridError::new("OS randomness failed."))?;
            getrandom::getrandom(&mut nonce).map_err(|_| HybridError::new("OS randomness failed."))?;
            (seed, salt, nonce, None)
        }
    };
    let packed = kem::encapsulate_seed_recorded(public_key, &seed, &salt, kem_coins)?;
    let transcript = transcript(public_key, &salt, &packed.mlkem_ct, &packed.eph_public, &packed.wrapped_seed, &message_nonce, extra);
    let session = session_key(&packed.ss_pq, &packed.ss_ecdh, &seed, &psk, &salt, &transcript, info)?;
    let cipher = Aes256Gcm::new((&session).into());
    let body = cipher
        .encrypt(&Nonce::from(message_nonce), Payload { msg: plain, aad: &transcript })
        .map_err(|_| HybridError::new("The message could not be sealed."))?;
    let split = body.len() - 16;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&body[split..]);
    let bundle = Bundle {
        v: BUNDLE_VERSION,
        salt: kem::b64(&salt),
        mlkem_ct: kem::b64(&packed.mlkem_ct),
        eph_x25519: kem::b64(&packed.eph_public),
        wrapped_seed: kem::b64(&packed.wrapped_seed),
        nonce: kem::b64(&message_nonce),
        ct: kem::b64(&body[..split]),
        tag: kem::b64(&tag),
    };
    Ok(Parts {
        bundle,
        plain: plain.to_vec(),
        seed,
        salt,
        psk,
        session,
        nonce: message_nonce,
        tag,
        preview: packed.preview,
    })
}

fn open_plain(
    bundle_text: &str,
    public_key: &str,
    private_key: &str,
    shared_key: &str,
    info: &[u8],
    extra: &[u8],
) -> Result<Parts, HybridError> {
    let psk = kem::parse_shared_key(shared_key)?;
    if public_key.trim().is_empty() {
        return Err(HybridError::new("Public key is required."));
    }
    let value: serde_json::Value = serde_json::from_str(bundle_text).map_err(|_| HybridError::new("Ciphertext bundle is not valid."))?;
    if value.get("v").and_then(|item| item.as_u64()) != Some(BUNDLE_VERSION) {
        return Err(HybridError::new("Ciphertext bundle is not valid."));
    }
    let salt = field(&value, "salt")?;
    let mlkem_ct = field(&value, "mlkem_ct")?;
    let eph = field(&value, "eph_x25519")?;
    let wrapped = field(&value, "wrapped_seed")?;
    let nonce = field(&value, "nonce")?;
    let ciphertext = field(&value, "ct")?;
    let tag = field(&value, "tag")?;
    if salt.len() != SEED_LEN || nonce.len() != 12 || tag.len() != 16 {
        return Err(HybridError::new("These keys do not open this ciphertext."));
    }
    let (ss_pq, ss_ecdh, seed) = kem::decapsulate_seed(private_key, &mlkem_ct, &eph, &wrapped, &salt)?;
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&nonce);
    let mut salt_arr = [0u8; 32];
    salt_arr.copy_from_slice(&salt);
    let transcript = transcript(public_key, &salt, &mlkem_ct, &eph, &wrapped, &nonce_arr, extra);
    let session = session_key(&ss_pq, &ss_ecdh, &seed, &psk, &salt_arr, &transcript, info)?;
    let cipher = Aes256Gcm::new((&session).into());
    let mut body = ciphertext;
    body.extend_from_slice(&tag);
    let plain = cipher
        .decrypt(&Nonce::from(nonce_arr), Payload { msg: &body, aad: &transcript })
        .map_err(|_| HybridError::new("These keys do not open this ciphertext."))?;
    let mut tag_arr = [0u8; 16];
    tag_arr.copy_from_slice(&tag);
    let bundle = Bundle {
        v: BUNDLE_VERSION,
        salt: kem::b64(&salt),
        mlkem_ct: kem::b64(&mlkem_ct),
        eph_x25519: kem::b64(&eph),
        wrapped_seed: kem::b64(&wrapped),
        nonce: kem::b64(&nonce),
        ct: kem::b64(&body[..body.len() - 16]),
        tag: kem::b64(&tag),
    };
    Ok(Parts {
        bundle,
        plain,
        seed,
        salt: salt_arr,
        psk,
        session,
        nonce: nonce_arr,
        tag: tag_arr,
        preview: kem::ciphertext_preview(&mlkem_ct),
    })
}

fn session_key(
    ss_pq: &[u8; 32],
    ss_ecdh: &[u8; 32],
    seed: &[u8; 32],
    psk: &[u8; 32],
    salt: &[u8; 32],
    transcript: &[u8],
    info: &[u8],
) -> Result<[u8; 32], HybridError> {
    let mut ikm = Vec::with_capacity(128);
    ikm.extend_from_slice(ss_pq);
    ikm.extend_from_slice(ss_ecdh);
    ikm.extend_from_slice(seed);
    ikm.extend_from_slice(psk);
    let mut full_info = Vec::with_capacity(info.len() + transcript.len());
    full_info.extend_from_slice(info);
    full_info.extend_from_slice(transcript);
    let key = kem::hkdf(&ikm, Some(salt), &full_info)?;
    ikm.zeroize();
    Ok(key)
}

fn transcript(public_key: &str, salt: &[u8], mlkem_ct: &[u8], eph: &[u8], wrapped: &[u8], nonce: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    for part in [public_key.as_bytes(), salt, mlkem_ct, eph, wrapped, nonce] {
        hasher.update((part.len() as u32).to_be_bytes());
        hasher.update(part);
    }
    if !extra.is_empty() {
        hasher.update((extra.len() as u32).to_be_bytes());
        hasher.update(extra);
    }
    hasher.finalize().to_vec()
}

fn field(bundle: &serde_json::Value, name: &str) -> Result<Vec<u8>, HybridError> {
    let value = bundle.get(name).and_then(|item| item.as_str()).ok_or_else(|| HybridError::new("Ciphertext bundle is not valid."))?;
    if value.is_empty() && name != "ct" {
        return Err(HybridError::new("Ciphertext bundle is not valid."));
    }
    kem::unb64(value)
}

fn dump_bundle(bundle: &Bundle) -> String {
    format!(
        "{{\n  \"v\": {},\n  \"salt\": {},\n  \"mlkem_ct\": {},\n  \"eph_x25519\": {},\n  \"wrapped_seed\": {},\n  \"nonce\": {},\n  \"ct\": {},\n  \"tag\": {}\n}}",
        bundle.v,
        json_string(&bundle.salt),
        json_string(&bundle.mlkem_ct),
        json_string(&bundle.eph_x25519),
        json_string(&bundle.wrapped_seed),
        json_string(&bundle.nonce),
        json_string(&bundle.ct),
        json_string(&bundle.tag),
    )
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

fn file_extra(name: &str) -> Vec<u8> {
    let mut extra = b"name\x00".to_vec();
    extra.extend_from_slice(name.as_bytes());
    extra
}

fn read_container(blob: &[u8]) -> Result<(serde_json::Value, Vec<u8>), HybridError> {
    if blob.len() < 9 || &blob[..4] != FILE_MAGIC {
        return Err(HybridError::new("This file is not an EncryDecry file."));
    }
    if blob[4] == 1 {
        return Err(HybridError::new("This file is EncryDecry version 1. Only version 2 opens."));
    }
    if blob[4] != FILE_VERSION {
        return Err(HybridError::new("This file is not an EncryDecry file."));
    }
    let header_len = u32::from_be_bytes([blob[5], blob[6], blob[7], blob[8]]) as usize;
    if header_len > HEADER_LIMIT || blob.len() < 9 + header_len {
        return Err(HybridError::new("This file is not an EncryDecry file."));
    }
    let header: serde_json::Value =
        serde_json::from_slice(&blob[9..9 + header_len]).map_err(|_| HybridError::new("This file is not an EncryDecry file."))?;
    if header.get("v").and_then(|item| item.as_u64()) != Some(u64::from(FILE_VERSION)) {
        return Err(HybridError::new("This file is not an EncryDecry file."));
    }
    Ok((header, blob[9 + header_len..].to_vec()))
}

fn run(message: &str, recovered: &str, matched: bool, note: &str, opened: bool, bundle_json: String, elapsed_ms: f64, parts: &Parts) -> HybridRun {
    HybridRun {
        message: message.to_string(),
        recovered_text: recovered.to_string(),
        matched,
        note: note.to_string(),
        readable: true,
        opened,
        bundle_json,
        elapsed_ms,
        seed_fp: fp(&parts.seed),
        salt_fp: fp(&parts.salt),
        psk_fp: fp(&parts.psk),
        session_fp: fp(&parts.session),
        nonce_hex: kem::hex_encode(&parts.nonce),
        tag_hex: kem::hex_encode(&parts.tag),
        kem_preview: parts.preview.clone(),
    }
}

fn fp(data: &[u8]) -> String {
    kem::hex_encode(&Sha256::digest(data))[..8].to_string()
}
