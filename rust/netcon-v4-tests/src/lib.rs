use std::path::PathBuf;

use sha2::{Digest, Sha512};

pub fn vector_file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/releases/netcon-encrydecry/vectors/netcon-v4.json")
}

pub fn vectors() -> serde_json::Value {
    let text = std::fs::read_to_string(vector_file()).expect("netcon-v4.json");
    serde_json::from_str(&text).expect("netcon-v4.json is JSON")
}

pub fn unhex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i]);
        let lo = hex_val(bytes[i + 1]);
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

fn hex_val(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("bad hex"),
    }
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// Same expansion as make_vectors.py `stream`.
pub fn stream(label: &str, length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut counter = 0u64;
    while out.len() < length {
        let block = sha512(format!("netcon-v4 vector {label} {counter}").as_bytes());
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(length);
    out
}
