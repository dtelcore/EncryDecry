use std::collections::HashMap;

use num_bigint::BigInt;
use num_traits::Signed;
use serde::Serialize;
use serde_json::{json, Value};

use encrydecry_hybrid::{
    example_keys, generate_keypair, generate_shared_key, open_bundle, open_file, ratchet_shared_key, run_experiment,
    seal_file, seal_message,
};

use crate::cipher::{self, decode_text, decrypt, derive_keys, encrypt, parse_int, show};

const HISTORY_LIMIT: usize = 12;

#[derive(Clone, Debug, Serialize)]
pub struct RsaForm {
    pub p: String,
    pub q: String,
    pub e: String,
    pub mode: String,
    pub message: String,
    pub cipher: String,
    pub status: String,
    pub guide: String,
    pub guide_state: String,
    pub result: String,
    pub result_ok: Option<bool>,
    pub history: Vec<String>,
    keys_ok: bool,
    issues: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct HybridForm {
    pub public_key: String,
    pub private_key: String,
    pub shared_key: String,
    pub auto_ratchet: bool,
    pub message: String,
    pub cipher: String,
    pub result: String,
    pub result_ok: Option<bool>,
    pub report: Option<Value>,
    pub elapsed_ms: Option<f64>,
    pub history: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SystemForm {
    pub public_key: String,
    pub private_key: String,
    pub shared_key: String,
    pub result: String,
    pub result_ok: Option<bool>,
}

pub struct Download {
    pub body: Vec<u8>,
    pub name: String,
    pub mime: String,
}

pub fn blank_rsa() -> RsaForm {
    RsaForm {
        p: String::new(),
        q: String::new(),
        e: String::new(),
        mode: "number".to_string(),
        message: String::new(),
        cipher: String::new(),
        status: "Enter two primes and a public exponent, or load the tiny example.".to_string(),
        guide: "Choose Number or Text, then type a message.".to_string(),
        guide_state: "info".to_string(),
        result: "Press Tiny example, or type p, q, and e.".to_string(),
        result_ok: None,
        history: Vec::new(),
        keys_ok: false,
        issues: Vec::new(),
    }
}

pub fn blank_hybrid() -> HybridForm {
    HybridForm {
        public_key: String::new(),
        private_key: String::new(),
        shared_key: String::new(),
        auto_ratchet: false,
        message: String::new(),
        cipher: String::new(),
        result: "Generate keys, or load the example, then run a round-trip.".to_string(),
        result_ok: None,
        report: None,
        elapsed_ms: None,
        history: Vec::new(),
    }
}

pub fn blank_system() -> SystemForm {
    SystemForm {
        public_key: String::new(),
        private_key: String::new(),
        shared_key: String::new(),
        result: "Type a shared key, generate keys for it, save the keys, then encrypt or decrypt a file.".to_string(),
        result_ok: None,
    }
}

pub fn handle_rsa(form: &HashMap<String, String>, state: &RsaForm) -> RsaForm {
    let mut state = state.clone();
    let action = form.get("action").map(String::as_str).unwrap_or("");
    if action == "example" {
        state.p = "3".to_string();
        state.q = "11".to_string();
        state.e = "3".to_string();
        state.mode = "number".to_string();
        state.message = "5".to_string();
        state.cipher.clear();
        state.result = "Tiny example loaded. Press Encrypt. 5 should become 26.".to_string();
        state.result_ok = None;
        apply_keys(&mut state, &BigInt::from(3), &BigInt::from(11), &BigInt::from(3));
        state.guide = "5 fits in n = 33.".to_string();
        state.guide_state = "ok".to_string();
        return state;
    }
    state.mode = if form.get("mode").map(String::as_str) == Some("text") { "text".to_string() } else { "number".to_string() };
    state.p = field(form, "p");
    state.q = field(form, "q");
    state.e = field(form, "e");
    state.message = field(form, "message");
    state.cipher = field(form, "cipher");
    let parsed = match (parse_int(&state.p, "p"), parse_int(&state.q, "q"), parse_int(&state.e, "e")) {
        (Ok(p), Ok(q), Ok(e)) => Some((p, q, e)),
        (p, q, e) => {
            let errors = [p.err(), q.err(), e.err()].into_iter().flatten().collect::<Vec<_>>();
            state.guide = errors.join(" · ");
            state.guide_state = "bad".to_string();
            state.result = state.guide.clone();
            state.result_ok = Some(false);
            let label = if action.is_empty() { "check" } else { action };
            remember(&mut state.history, &format!("{label}  fail: {}", state.result));
            return state;
        }
    };
    let (p, q, e) = parsed.unwrap();
    let keys = apply_keys(&mut state, &p, &q, &e);
    let (guide, guide_state, message_int) = message_status(&state.mode, &state.message, keys.n.as_ref());
    state.guide = guide.clone();
    state.guide_state = guide_state.clone();
    if action == "encrypt" {
        rsa_encrypt(&mut state, &e, &keys, message_int.as_ref(), &guide, &guide_state);
    } else if action == "decrypt" {
        rsa_decrypt(&mut state, &keys);
    } else if action == "roundtrip" {
        rsa_round_trip(&mut state, &e, &keys, message_int.as_ref(), &guide, &guide_state);
    } else if guide_state == "bad" {
        state.cipher.clear();
        state.result = "Can't encrypt this message yet.".to_string();
        state.result_ok = Some(false);
    } else if guide_state == "ok" {
        state.result = "Press Encrypt.".to_string();
        state.result_ok = None;
    }
    state
}

pub fn handle_hybrid(form: &HashMap<String, String>, state: &HybridForm) -> HybridForm {
    let mut state = state.clone();
    state.report = None;
    let action = form.get("action").map(String::as_str).unwrap_or("");
    read_hybrid(&mut state, form);
    if action == "keygen" {
        let (public, private) = generate_keypair().unwrap_or_default_pair();
        state.public_key = public;
        state.private_key = private;
        state.shared_key = generate_shared_key().unwrap_or_default();
        state.cipher.clear();
        state.result = "New keys and a new shared key are ready.".to_string();
        state.result_ok = None;
        state.elapsed_ms = None;
        return state;
    }
    if action == "keygen_for" {
        let (public, private) = generate_keypair().unwrap_or_default_pair();
        state.public_key = public;
        state.private_key = private;
        state.cipher.clear();
        state.result = if state.shared_key.trim().is_empty() {
            "Public and private keys are ready. Type your shared key.".to_string()
        } else {
            "Public and private keys are ready for the shared key you typed.".to_string()
        };
        state.result_ok = None;
        state.elapsed_ms = None;
        return state;
    }
    if action == "example" {
        if let Ok((public, private, shared, message)) = example_keys() {
            state.public_key = public;
            state.private_key = private;
            state.shared_key = shared;
            state.message = message;
        }
        state.cipher.clear();
        state.auto_ratchet = false;
        state.result = "Example loaded. Press Round-trip to seal the message and open it again.".to_string();
        state.result_ok = None;
        state.elapsed_ms = None;
        return state;
    }
    if action == "ratchet" {
        return ratchet(&mut state);
    }
    if action != "decrypt" && action != "roundtrip" && action != "encrypt" {
        state.result = "Choose Encrypt, Decrypt, or Round-trip.".to_string();
        state.result_ok = None;
        return state;
    }
    let outcome = if action == "decrypt" {
        open_bundle(&state.cipher, &state.public_key, &state.private_key, &state.shared_key)
    } else if action == "roundtrip" {
        run_experiment(&state.public_key, &state.private_key, &state.shared_key, &state.message)
    } else {
        seal_message(&state.message, &state.public_key, &state.shared_key)
    };
    let report = match outcome {
        Ok(report) => report,
        Err(err) => {
            state.result = err.to_string();
            state.result_ok = Some(false);
            state.elapsed_ms = None;
            remember(&mut state.history, &format!("{action}  fail: {err}"));
            return state;
        }
    };
    state.elapsed_ms = Some(report.elapsed_ms);
    if action != "decrypt" {
        state.cipher = report.bundle_json.clone();
    }
    state.result = format!("{} {:.2} ms.", report.note, report.elapsed_ms);
    state.result_ok = Some(report.matched);
    remember(&mut state.history, &format!("{action}  {}  {:.2} ms", report.note, report.elapsed_ms));
    if state.auto_ratchet && report.matched {
        if let Ok(next) = ratchet_shared_key(&state.shared_key) {
            state.shared_key = next;
            state.result.push_str(" Shared key advanced.");
        }
    }
    state.report = Some(report_view(&report));
    state
}

pub fn handle_system(form: &HashMap<String, String>, plain: Option<(&str, &[u8])>, sealed: Option<(&str, &[u8])>, state: &SystemForm) -> (SystemForm, Option<Download>) {
    let mut state = state.clone();
    let action = form.get("action").map(String::as_str).unwrap_or("");
    state.public_key = field(form, "public_key");
    state.private_key = field(form, "private_key");
    state.shared_key = field(form, "shared_key");
    if action == "keygen_for" {
        if let Ok((public, private)) = generate_keypair() {
            state.public_key = public;
            state.private_key = private;
        }
        state.result = if state.shared_key.trim().is_empty() {
            "Public and private keys are ready. Type your shared key.".to_string()
        } else {
            "Public and private keys are ready for the shared key you typed.".to_string()
        };
        state.result_ok = None;
        return (state, None);
    }
    if action == "save_keys" {
        return save_keys(state);
    }
    if action == "encrypt" {
        return seal_upload(state, plain);
    }
    if action == "decrypt" {
        return open_upload(state, sealed);
    }
    state.result = "Choose Encrypt file or Decrypt file.".to_string();
    state.result_ok = None;
    (state, None)
}

pub fn system_too_large(state: &SystemForm) -> SystemForm {
    let mut state = state.clone();
    state.result = "That file is larger than 32 MB.".to_string();
    state.result_ok = Some(false);
    state
}

fn save_keys(mut state: SystemForm) -> (SystemForm, Option<Download>) {
    let public = state.public_key.trim();
    let private = state.private_key.trim();
    let shared = state.shared_key.trim();
    if public.is_empty() || private.is_empty() || shared.is_empty() {
        state.result = "Generate keys and type the shared key before saving.".to_string();
        state.result_ok = Some(false);
        return (state, None);
    }
    let text = format!("public_key\n{public}\n\nprivate_key\n{private}\n\nshared_key\n{shared}\n");
    state.result = "Keys saved. Keep that file. The sealed file does not contain the private key or the shared key.".to_string();
    state.result_ok = Some(true);
    (
        state,
        Some(Download { body: text.into_bytes(), name: "encrydecry-keys.txt".to_string(), mime: "text/plain".to_string() }),
    )
}

fn seal_upload(mut state: SystemForm, plain: Option<(&str, &[u8])>) -> (SystemForm, Option<Download>) {
    let Some((filename, bytes)) = plain else {
        state.result = "Choose a file to encrypt.".to_string();
        state.result_ok = Some(false);
        return (state, None);
    };
    if filename.trim().is_empty() {
        state.result = "Choose a file to encrypt.".to_string();
        state.result_ok = Some(false);
        return (state, None);
    }
    let name = download_name(filename);
    match seal_file(bytes, &name, &state.public_key, &state.shared_key) {
        Ok(sealed) => {
            state.result = format!("Sealed {name}.");
            state.result_ok = Some(true);
            (state, Some(Download { body: sealed, name: format!("{name}.ed"), mime: "application/octet-stream".to_string() }))
        }
        Err(err) => {
            state.result = err.to_string();
            state.result_ok = Some(false);
            (state, None)
        }
    }
}

fn open_upload(mut state: SystemForm, sealed: Option<(&str, &[u8])>) -> (SystemForm, Option<Download>) {
    let Some((filename, bytes)) = sealed else {
        state.result = "Choose a sealed file to decrypt.".to_string();
        state.result_ok = Some(false);
        return (state, None);
    };
    if filename.trim().is_empty() {
        state.result = "Choose a sealed file to decrypt.".to_string();
        state.result_ok = Some(false);
        return (state, None);
    }
    match open_file(bytes, &state.private_key, &state.shared_key) {
        Ok((plain, name)) => {
            let name = download_name(&name);
            state.result = format!("Opened {name}.");
            state.result_ok = Some(true);
            (state, Some(Download { body: plain, name, mime: "application/octet-stream".to_string() }))
        }
        Err(err) => {
            state.result = err.to_string();
            state.result_ok = Some(false);
            (state, None)
        }
    }
}

fn download_name(name: &str) -> String {
    let base = std::path::Path::new(name)
        .file_name()
        .and_then(|item| item.to_str())
        .unwrap_or("")
        .replace(['\n', '\r', '"'], "");
    if base.is_empty() || base == "." || base == ".." {
        "file".to_string()
    } else {
        base
    }
}

fn ratchet(state: &mut HybridForm) -> HybridForm {
    match ratchet_shared_key(&state.shared_key) {
        Ok(next) => {
            state.shared_key = next;
            state.result = "Shared key advanced. Bundles sealed with the previous key stay sealed.".to_string();
            state.result_ok = Some(true);
            state.elapsed_ms = None;
            remember(&mut state.history, "ratchet  shared key advanced");
        }
        Err(err) => {
            state.result = err.to_string();
            state.result_ok = Some(false);
            remember(&mut state.history, &format!("ratchet  fail: {err}"));
        }
    }
    state.clone()
}

fn report_view(report: &encrydecry_hybrid::HybridRun) -> Value {
    let bars = bars(&report.kem_preview);
    json!({
        "matched": report.matched,
        "note": report.note,
        "message": report.message,
        "recovered_text": report.recovered_text,
        "readable": report.readable,
        "opened": report.opened,
        "elapsed_ms": report.elapsed_ms,
        "seed_fp": report.seed_fp,
        "salt_fp": report.salt_fp,
        "psk_fp": report.psk_fp,
        "session_fp": report.session_fp,
        "nonce_hex": report.nonce_hex,
        "tag_hex": report.tag_hex,
        "kem_preview": report.kem_preview,
        "encrypt_bars": bars,
    })
}

fn bars(values: &[u16]) -> Vec<Value> {
    let peak = values.iter().map(|value| u32::from(*value)).max().unwrap_or(1).max(1);
    values
        .iter()
        .map(|value| {
            let height = if *value == 0 { 8 } else { (u32::from(*value) * 100 / peak).max(14) };
            json!({ "height": height, "down": false })
        })
        .collect()
}

fn read_hybrid(state: &mut HybridForm, form: &HashMap<String, String>) {
    state.public_key = field(form, "public_key");
    state.private_key = field(form, "private_key");
    state.shared_key = field(form, "shared_key");
    state.message = field(form, "message");
    state.cipher = field(form, "cipher");
    state.auto_ratchet = form.get("auto_ratchet").map(String::as_str) == Some("1");
}

fn apply_keys(state: &mut RsaForm, p: &BigInt, q: &BigInt, e: &BigInt) -> cipher::KeyStatus {
    let keys = derive_keys(p, q, e);
    if keys.ok() {
        let n = keys.n.clone().unwrap();
        state.status = format!(
            "n = {n}    private d = {}    φ(n) = {}\nReady. A number from 0 to {} can be encrypted.",
            keys.d.clone().unwrap(),
            keys.phi.clone().unwrap(),
            &n - 1
        );
    } else {
        state.status = format!(
            "n = {}    private d = {}    φ(n) = {}\n{}",
            show(&keys.n),
            show(&keys.d),
            show(&keys.phi),
            keys.status_line()
        );
    }
    state.keys_ok = keys.ok();
    state.issues = keys.issues.clone();
    keys
}

fn message_status(mode: &str, plain: &str, n: Option<&BigInt>) -> (String, String, Option<BigInt>) {
    let Some(n) = n else {
        return ("n is not available yet.".to_string(), "bad".to_string(), None);
    };
    if mode == "text" {
        if plain.is_empty() {
            return (format!("Type some text. With n = {n}, only a very small message will fit."), "info".to_string(), None);
        }
        let value = BigInt::from_bytes_be(num_bigint::Sign::Plus, plain.as_bytes());
        if &value < n {
            return ("This text fits.".to_string(), "ok".to_string(), Some(value));
        }
        if value.bits() <= 80 {
            return (
                format!("This text is the number {value}, which is not smaller than n = {n}. Switch to Number (0 to {}), or choose larger primes.", n - 1),
                "bad".to_string(),
                None,
            );
        }
        return (
            format!(
                "This text does not fit in n = {n}. Words are stored as one number that must be smaller than n, and this is much larger. Switch to Number (0 to {}), or use larger primes such as 251 and 257 for a short word.",
                n - 1
            ),
            "bad".to_string(),
            None,
        );
    }
    let text = plain.trim();
    if text.is_empty() {
        return (format!("Enter a whole number from 0 to {}.", n - 1), "info".to_string(), None);
    }
    let Ok(value) = parse_int(text, "message") else {
        return ("Use digits only in Number mode, or switch to Text.".to_string(), "bad".to_string(), None);
    };
    if value.is_negative() || &value >= n {
        return (format!("{value} does not fit. Use a number from 0 to {}.", n - 1), "bad".to_string(), None);
    }
    (format!("{value} fits in n = {n}."), "ok".to_string(), Some(value))
}

fn rsa_encrypt(state: &mut RsaForm, e: &BigInt, keys: &cipher::KeyStatus, message: Option<&BigInt>, guide: &str, guide_state: &str) {
    let Some(n) = keys.n.as_ref() else {
        fail_guide(state, "encrypt", guide);
        return;
    };
    if guide_state != "ok" || message.is_none() {
        fail_guide(state, "encrypt", guide);
        return;
    }
    let message = message.unwrap();
    match encrypt(message, e, n) {
        Ok(ciphertext) => {
            state.cipher = ciphertext.to_string();
            let sentence = format!("Encrypted {} → {ciphertext}.", flat(&state.message));
            finish_rsa(state, "encrypt", &sentence, keys.ok(), &format!("{} -> {ciphertext}", flat(&state.message)));
        }
        Err(err) => {
            state.cipher.clear();
            state.result = err.to_string();
            state.result_ok = Some(false);
            remember(&mut state.history, &format!("encrypt  fail: {err}"));
        }
    }
}

fn rsa_decrypt(state: &mut RsaForm, keys: &cipher::KeyStatus) {
    let (Some(n), Some(d)) = (keys.n.as_ref(), keys.d.as_ref()) else {
        state.result = "There is no private key d, so this cannot be opened.".to_string();
        state.result_ok = Some(false);
        remember(&mut state.history, "decrypt  fail: no private exponent");
        return;
    };
    let ciphertext = match parse_int(state.cipher.trim(), "ciphertext") {
        Ok(value) => value,
        Err(_) => {
            state.result = "The ciphertext has to be a whole number.".to_string();
            state.result_ok = Some(false);
            remember(&mut state.history, "decrypt  fail: The ciphertext has to be a whole number.");
            return;
        }
    };
    let message = match decrypt(&ciphertext, d, n) {
        Ok(value) => value,
        Err(err) => {
            state.result = err.to_string();
            state.result_ok = Some(false);
            remember(&mut state.history, &format!("decrypt  fail: {err}"));
            return;
        }
    };
    let recovered = if state.mode == "text" {
        match decode_text(&message) {
            Ok(text) => text,
            Err(err) => {
                state.result = err.to_string();
                state.result_ok = Some(false);
                remember(&mut state.history, &format!("decrypt  fail: {err}"));
                return;
            }
        }
    } else {
        message.to_string()
    };
    state.message = recovered.clone();
    let sentence = format!("Decrypted {ciphertext} → {}.", flat(&recovered));
    finish_rsa(state, "decrypt", &sentence, keys.ok(), &format!("{ciphertext} -> {}", flat(&recovered)));
}

fn rsa_round_trip(state: &mut RsaForm, e: &BigInt, keys: &cipher::KeyStatus, message: Option<&BigInt>, guide: &str, guide_state: &str) {
    if keys.n.is_none() || keys.d.is_none() {
        state.result = "There is no private key d, so a round-trip cannot run.".to_string();
        state.result_ok = Some(false);
        remember(&mut state.history, "round-trip  fail: no private exponent");
        return;
    }
    if guide_state != "ok" || message.is_none() {
        state.cipher.clear();
        state.result = guide.to_string();
        state.result_ok = Some(false);
        remember(&mut state.history, &format!("round-trip  fail: {guide}"));
        return;
    }
    let n = keys.n.as_ref().unwrap();
    let d = keys.d.as_ref().unwrap();
    let message = message.unwrap();
    let ciphertext = match encrypt(message, e, n) {
        Ok(value) => value,
        Err(err) => {
            state.cipher.clear();
            state.result = err.to_string();
            state.result_ok = Some(false);
            remember(&mut state.history, &format!("round-trip  fail: {err}"));
            return;
        }
    };
    let recovered_int = match decrypt(&ciphertext, d, n) {
        Ok(value) => value,
        Err(err) => {
            state.cipher.clear();
            state.result = err.to_string();
            state.result_ok = Some(false);
            remember(&mut state.history, &format!("round-trip  fail: {err}"));
            return;
        }
    };
    let (recovered, matched) = if state.mode == "text" {
        match decode_text(&recovered_int) {
            Ok(text) => {
                let matched = text == state.message;
                (text, matched)
            }
            Err(err) => {
                state.cipher.clear();
                state.result = err.to_string();
                state.result_ok = Some(false);
                remember(&mut state.history, &format!("round-trip  fail: {err}"));
                return;
            }
        }
    } else {
        (recovered_int.to_string(), &recovered_int == message)
    };
    state.cipher = ciphertext.to_string();
    let sentence = if matched {
        format!("Round-trip matched. {} → {ciphertext} → {}.", flat(&state.message), flat(&recovered))
    } else {
        format!("Round-trip did not match. It came back as {}.", flat(&recovered))
    };
    finish_rsa(
        state,
        "round-trip",
        &sentence,
        matched && keys.ok(),
        &format!("{} -> {ciphertext} -> {}", flat(&state.message), flat(&recovered)),
    );
    if matched && !keys.ok() {
        state.result = format!("{sentence} Keys are not valid: {}", state.issues.join("; "));
        state.result_ok = Some(false);
    }
}

fn fail_guide(state: &mut RsaForm, action: &str, guide: &str) {
    state.cipher.clear();
    state.result = guide.to_string();
    state.result_ok = Some(false);
    remember(&mut state.history, &format!("{action}  fail: {guide}"));
}

fn finish_rsa(state: &mut RsaForm, action: &str, sentence: &str, ok: bool, detail: &str) {
    if ok {
        state.result = sentence.to_string();
        state.result_ok = Some(true);
        remember(&mut state.history, &format!("{action}  {detail}  ok"));
        return;
    }
    let issues = state.issues.join("; ");
    state.result = if issues.is_empty() { sentence.to_string() } else { format!("{sentence} Keys are not valid: {issues}") };
    state.result_ok = Some(false);
    let why = if issues.is_empty() { sentence.to_string() } else { issues };
    remember(&mut state.history, &format!("{action}  {detail}  fail: {why}"));
}

fn remember(history: &mut Vec<String>, line: &str) {
    history.push(line.to_string());
    if history.len() > HISTORY_LIMIT {
        let drop_count = history.len() - HISTORY_LIMIT;
        history.drain(0..drop_count);
    }
}

fn field(form: &HashMap<String, String>, name: &str) -> String {
    form.get(name).cloned().unwrap_or_default()
}

fn flat(text: &str) -> String {
    let shown = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if shown.is_empty() { "\"\"".to_string() } else { shown }
}

trait PairDefault {
    fn unwrap_or_default_pair(self) -> (String, String);
}

impl PairDefault for Result<(String, String), encrydecry_hybrid::HybridError> {
    fn unwrap_or_default_pair(self) -> (String, String) {
        self.unwrap_or_else(|_| (String::new(), String::new()))
    }
}
