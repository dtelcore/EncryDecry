use std::fs;
use std::path::PathBuf;
use std::process::Command;

use encrydecry_hybrid::{
    decapsulate_mlkem, open_bundle, open_file, parse_private, parse_shared_key, ratchet_shared_key, seal_file_recorded,
    seal_message_recorded, RecordedKem, RecordedSeal,
};
use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn vector() -> Value {
    let path = repo_root().join("tests/supertest/kat/hybrid-aead-v3.json");
    serde_json::from_slice(&fs::read(path).expect("kat")).expect("kat json")
}

fn hex(value: &Value, name: &str) -> Vec<u8> {
    unhex(value[name].as_str().unwrap())
}

fn array32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32")
}

fn array12(bytes: &[u8]) -> [u8; 12] {
    bytes.try_into().expect("12")
}

fn recorded(vec: &Value) -> RecordedSeal {
    RecordedSeal {
        seed: array32(&hex(vec, "seed_hex")),
        salt: array32(&hex(vec, "salt_hex")),
        message_nonce: array12(&hex(vec, "message_nonce_hex")),
        kem: RecordedKem {
            mlkem_ct: hex(vec, "mlkem_ct_hex"),
            ss_pq: array32(&hex(vec, "ss_pq_hex")),
            eph_sk: array32(&hex(vec, "eph_sk_hex")),
            wrap_nonce: array12(&hex(vec, "wrap_nonce_hex")),
        },
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn recorded_encapsulation_decapsulates() {
    let vec = vector();
    let (sk, _) = parse_private(vec["private_key"].as_str().unwrap()).unwrap();
    let ss = decapsulate_mlkem(&sk, &hex(&vec, "mlkem_ct_hex")).expect("decaps");
    assert_eq!(ss.as_slice(), hex(&vec, "ss_pq_hex"));
}

#[test]
fn passphrase_and_ratchet_match_the_vector() {
    let vec = vector();
    assert_eq!(
        hex_encode(&parse_shared_key(vec["passphrase"].as_str().unwrap()).unwrap()),
        vec["passphrase_psk_hex"].as_str().unwrap()
    );
    assert_eq!(parse_shared_key(vec["shared_key"].as_str().unwrap()).unwrap().as_slice(), hex(&vec, "psk_hex"));
    assert_eq!(
        ratchet_shared_key(vec["shared_key"].as_str().unwrap()).unwrap(),
        vec["ratchet_shared_key"].as_str().unwrap()
    );
}

#[test]
fn fixed_coins_reproduce_the_message_bundle() {
    let vec = vector();
    let coins = recorded(&vec);
    let sealed = seal_message_recorded(
        vec["message"]["plaintext"].as_str().unwrap(),
        vec["public_key"].as_str().unwrap(),
        vec["shared_key"].as_str().unwrap(),
        &coins,
    )
    .unwrap();
    assert_eq!(sealed.bundle_json, vec["message"]["bundle_json"].as_str().unwrap());
    let opened = open_bundle(
        vec["message"]["bundle_json"].as_str().unwrap(),
        vec["public_key"].as_str().unwrap(),
        vec["private_key"].as_str().unwrap(),
        vec["shared_key"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(opened.recovered_text, vec["message"]["plaintext"].as_str().unwrap());
}

#[test]
fn fixed_coins_reproduce_the_file_container() {
    let vec = vector();
    let coins = recorded(&vec);
    let plain = unhex(vec["file"]["plaintext_hex"].as_str().unwrap());
    let blob = seal_file_recorded(
        &plain,
        vec["file"]["name"].as_str().unwrap(),
        vec["public_key"].as_str().unwrap(),
        vec["shared_key"].as_str().unwrap(),
        Some(&coins),
    )
    .unwrap();
    assert_eq!(hex_encode(&blob), vec["file"]["container_hex"].as_str().unwrap());
    let (opened, name) = open_file(&unhex(vec["file"]["container_hex"].as_str().unwrap()), vec["private_key"].as_str().unwrap(), vec["shared_key"].as_str().unwrap()).unwrap();
    assert_eq!(opened, plain);
    assert_eq!(name, vec["file"]["name"].as_str().unwrap());
}

#[test]
fn fixture_png_opens() {
    let root = repo_root();
    let keys = fs::read_to_string(root.join("examples/fixtures/encrydecry-keys to test.txt")).unwrap();
    let found = key_sections(&keys);
    let sealed = fs::read(root.join("examples/fixtures/Untitled Design (7) (1).png.ed")).unwrap();
    let expected = fs::read(root.join("examples/fixtures/decryptedpng.png")).unwrap();
    let (plain, name) = open_file(&sealed, &found["private_key"], &found["shared_key"]).unwrap();
    assert_eq!(plain, expected);
    assert!(name.ends_with(".png"));
}

#[test]
fn python_cross_open() {
    let root = repo_root();
    let python = root.join("venv/bin/python");
    if !python.is_file() {
        eprintln!("skipping python cross-open; venv is missing");
        return;
    }
    let (public, private) = encrydecry_hybrid::generate_keypair().unwrap();
    let shared = encrydecry_hybrid::generate_shared_key().unwrap();
    let blob = encrydecry_hybrid::seal_file(b"rust-seal", "note.txt", &public, &shared).unwrap();
    let dir = std::env::temp_dir().join("encrydecry-hybrid-cross");
    fs::create_dir_all(&dir).unwrap();
    let sealed = dir.join("rust.ed");
    fs::write(&sealed, &blob).unwrap();
    let script = format!(
        r#"
import json, sys
from pathlib import Path
from encrydecry.hybrid import open_file, seal_file
plain, name = open_file(Path(sys.argv[1]).read_bytes(), sys.argv[2], sys.argv[3])
assert plain == b"rust-seal" and name == "note.txt"
blob = seal_file(b"python-seal", "from.py", sys.argv[4], sys.argv[3])
Path(sys.argv[5]).write_bytes(blob)
print("ok")
"#
    );
    let python_out = dir.join("python.ed");
    let output = Command::new(&python)
        .current_dir(&root)
        .arg("-c")
        .arg(&script)
        .arg(&sealed)
        .arg(&private)
        .arg(&shared)
        .arg(&public)
        .arg(&python_out)
        .output()
        .expect("python");
    assert!(output.status.success(), "python failed: {}", String::from_utf8_lossy(&output.stderr));
    let (plain, name) = open_file(&fs::read(&python_out).unwrap(), &private, &shared).unwrap();
    assert_eq!(plain, b"python-seal");
    assert_eq!(name, "from.py");
}

fn key_sections(text: &str) -> std::collections::HashMap<String, String> {
    let mut found = std::collections::HashMap::new();
    let mut current: Option<String> = None;
    let mut lines = Vec::new();
    for line in text.lines() {
        if matches!(line, "public_key" | "private_key" | "shared_key") {
            if let Some(name) = current.take() {
                found.insert(name, lines.join("\n").trim().to_string());
            }
            current = Some(line.to_string());
            lines.clear();
        } else {
            lines.push(line);
        }
    }
    if let Some(name) = current {
        found.insert(name, lines.join("\n").trim().to_string());
    }
    found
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
