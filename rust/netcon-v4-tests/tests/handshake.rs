use netcon_v4::{parse_fingerprint, parse_psk, ListenerHandshake, ListenerSecret, Ephemeral, CONFIRM};
use netcon_v4_tests::{unhex, vectors};

#[test]
fn listener_replays_recorded_handshake() {
    netcon_v4::assert_primitive_sizes();
    let doc = vectors();
    let hs = &doc["handshake"];
    let secret = ListenerSecret::decode(hs["listener_secret"].as_str().unwrap()).unwrap();
    let psk = parse_psk(hs["psk"].as_str().unwrap()).unwrap();
    let allowed = parse_fingerprint("nc4", hs["connector_fingerprint"].as_str().unwrap()).unwrap();
    let eph_doc = &hs["ephemeral"];
    let eph = Ephemeral {
        challenge: unhex(eph_doc["challenge"].as_str().unwrap()),
        x_sec: unhex(eph_doc["x_sec"].as_str().unwrap()),
        k_dk: unhex(eph_doc["k_dk"].as_str().unwrap()),
        h_sec: unhex(eph_doc["h_sec"].as_str().unwrap()),
        h_pub: unhex(eph_doc["h_pub"].as_str().unwrap()),
    };
    let mut listener = ListenerHandshake::new(secret, psk, vec![allowed]).unwrap();
    let m1 = listener.start(Some(eph)).unwrap();
    assert_eq!(hex(&m1), hs["m1"].as_str().unwrap());
    let m2 = unhex(hs["m2"].as_str().unwrap());
    let (mut session, fp) = listener.finish(&m2).unwrap();
    assert_eq!(fp, parse_fingerprint("nc4", hs["connector_fingerprint"].as_str().unwrap()).unwrap());
    let m3 = ListenerHandshake::confirm(&mut session).unwrap();
    assert_eq!(hex(&m3), hs["m3"].as_str().unwrap());
    let record = unhex(hs["c2l_record_0"].as_str().unwrap());
    let (kind, data) = session.open(&record).unwrap();
    assert_ne!(kind, CONFIRM);
    assert_eq!(hex(&data), hs["c2l_plain_0"].as_str().unwrap());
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
