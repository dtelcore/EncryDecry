use netcon_v4::{gate_for, schedule, traffic, Session, CONFIRM, DATA, MAGIC, M1_LEN, M2A_LEN, PAD, REKEY_EVERY, VERSION};
use netcon_v4_tests::stream;
use sha2::{Digest, Sha512};

#[test]
fn key_schedule_matches_python_vectors() {
    let doc = netcon_v4_tests::vectors();
    let v = &doc["key_schedule"];
    let psk = stream("psk", 32);
    assert_eq!(hex(&psk), v["psk"].as_str().unwrap());
    let parts = ["es", "ee", "ks", "ms", "ke", "he"].map(|name| stream(name, 32));
    for (name, part) in ["es", "ee", "ks", "ms", "ke", "he"].iter().zip(&parts) {
        assert_eq!(hex(part), v[name].as_str().unwrap());
    }
    let mut m1 = Vec::from(MAGIC.as_slice());
    m1.push(VERSION);
    m1.extend_from_slice(&stream("m1", M1_LEN - 5));
    let mut m2a = Vec::from(MAGIC.as_slice());
    m2a.push(VERSION);
    m2a.extend_from_slice(&stream("m2a", M2A_LEN - 5));
    let idbox = stream("idbox", netcon_v4::IDBOX_LEN);
    assert_eq!(hex(&Sha512::digest(&m1)), v["m1_sha512"].as_str().unwrap());
    assert_eq!(hex(&Sha512::digest(&m2a)), v["m2a_sha512"].as_str().unwrap());
    assert_eq!(hex(&Sha512::digest(&idbox)), v["idbox_sha512"].as_str().unwrap());

    let gate = gate_for(&psk, &m1, &m2a);
    assert_eq!(hex(&gate), v["gate"].as_str().unwrap());
    let mut ss = Vec::new();
    for part in &parts {
        ss.extend_from_slice(part);
    }
    ss.extend_from_slice(&psk);
    let (th1, prk, kid) = schedule(&ss, &m1, &m2a, &gate).unwrap();
    assert_eq!(hex(&th1), v["th1"].as_str().unwrap());
    assert_eq!(hex(&kid), v["kid"].as_str().unwrap());
    let mut m2 = m2a.clone();
    m2.extend_from_slice(&gate);
    m2.extend_from_slice(&idbox);
    let (k_c2l, k_l2c) = traffic(&prk, &m1, &m2);
    assert_eq!(hex(&k_c2l), v["k_c2l"].as_str().unwrap());
    assert_eq!(hex(&k_l2c), v["k_l2c"].as_str().unwrap());

    let mut listener = Session::listener(k_l2c, k_c2l);
    let mut connector = Session::connector(k_c2l, k_l2c);
    let m3 = listener.seal(CONFIRM, b"").unwrap();
    assert_eq!(hex(&m3), v["m3"].as_str().unwrap());
    let first = connector.seal(DATA, b"netcon-v4").unwrap();
    assert_eq!(hex(&first), v["c2l_record_0"].as_str().unwrap());
    for _ in 0..REKEY_EVERY - 1 {
        connector.seal(PAD, b"").unwrap();
    }
    let after = connector.seal(DATA, b"after rekey").unwrap();
    assert_eq!(hex(&after), v["c2l_record_1024"].as_str().unwrap());
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}
