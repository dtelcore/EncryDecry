use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{ProtocolError, Refused};
use crate::kdf::{gate_for, schedule, traffic};
use crate::kem::{self, ed25519_sign, ed25519_verify, mldsa_sign, mldsa_verify, x25519, x25519_public};
use crate::keys::{connector_fingerprint, fill_random, listener_fingerprint, show_fingerprint, ConnectorSecret, ListenerSecret};
use crate::session::Session;
use crate::{
    CONFIRM, CPUB_LEN, ED_SIG, GATE_LEN, HQC_CT, IDBOX_LEN, KEM_CT, KEM_EK, KEM_EK_AT, M1_LEN, M2A_LEN, M2_LEN, MCE_CT, PSK_LEN,
    X_LEN,
};

const SIG_PREFIX: &[u8] = b"netcon-v4 connector signature";

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Ephemeral {
    pub challenge: Vec<u8>,
    pub x_sec: Vec<u8>,
    pub k_dk: Vec<u8>,
    pub h_sec: Vec<u8>,
    pub h_pub: Vec<u8>,
}

impl Ephemeral {
    pub fn k_ek(&self) -> &[u8] {
        &self.k_dk[KEM_EK_AT..KEM_EK_AT + KEM_EK]
    }
}

pub fn new_ephemeral() -> Result<Ephemeral, ProtocolError> {
    let mut challenge = vec![0u8; 32];
    fill_random(&mut challenge)?;
    let (x_pub_unused, x_sec) = random_x25519()?;
    let _ = x_pub_unused;
    let (_ek, k_dk) = kem::mlkem_keygen()?;
    let (h_pub, h_sec) = kem::hqc_keygen()?;
    Ok(Ephemeral { challenge, x_sec, k_dk, h_sec, h_pub })
}

fn random_x25519() -> Result<(Vec<u8>, Vec<u8>), ProtocolError> {
    let mut secret = vec![0u8; 32];
    fill_random(&mut secret)?;
    let public = x25519_public(&secret)?.to_vec();
    Ok((public, secret))
}

pub struct ListenerHandshake {
    secret: ListenerSecret,
    psk: Vec<u8>,
    authorized: Vec<Vec<u8>>,
    ephemeral: Option<Ephemeral>,
    m1: Option<Vec<u8>>,
}

impl Drop for ListenerHandshake {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

impl ListenerHandshake {
    pub fn new(secret: ListenerSecret, psk: Vec<u8>, authorized: Vec<Vec<u8>>) -> Result<Self, ProtocolError> {
        if psk.len() != PSK_LEN {
            return Err(ProtocolError::new("The shared key must be 32 bytes."));
        }
        Ok(Self { secret, psk, authorized, ephemeral: None, m1: None })
    }

    pub fn start(&mut self, ephemeral: Option<Ephemeral>) -> Result<Vec<u8>, ProtocolError> {
        let eph = match ephemeral {
            Some(value) => value,
            None => new_ephemeral()?,
        };
        let x_pub = x25519_public(&eph.x_sec)?;
        let mut m1 = Vec::with_capacity(M1_LEN);
        m1.extend_from_slice(crate::MAGIC);
        m1.push(crate::VERSION);
        m1.extend_from_slice(&eph.challenge);
        m1.extend_from_slice(&self.secret.fp);
        m1.extend_from_slice(&x_pub);
        m1.extend_from_slice(eph.k_ek());
        m1.extend_from_slice(&eph.h_pub);
        if m1.len() != M1_LEN {
            return Err(ProtocolError::new("M1 is 8906 bytes."));
        }
        self.m1 = Some(m1.clone());
        self.ephemeral = Some(eph);
        Ok(m1)
    }

    pub fn finish(&mut self, m2: &[u8]) -> Result<(Session, Vec<u8>), ProtocolError> {
        let eph = self.ephemeral.as_ref().ok_or_else(|| ProtocolError::new("start() must run before finish()."))?;
        let m1 = self.m1.as_ref().ok_or_else(|| ProtocolError::new("start() must run before finish()."))?;
        if m2.len() != M2_LEN || &m2[..4] != crate::MAGIC || m2[4] != crate::VERSION {
            return Err(ProtocolError::new("This connection did not send a netcon version 4 handshake."));
        }
        let m2a = &m2[..M2A_LEN];
        let gate = &m2[M2A_LEN..M2A_LEN + GATE_LEN];
        let idbox = &m2[M2A_LEN + GATE_LEN..];
        let expect = gate_for(&self.psk, m1, m2a);
        if !bool::from(gate.ct_eq(&expect)) {
            return Err(Refused::new("The shared key did not match.").into());
        }
        let (ec_pub, ct_ks, ct_ms, ct_ke, ct_he) = split_m2a(m2a)?;
        let es = x25519(&self.secret.x_sec, ec_pub).map_err(|_| Refused::new("The handshake did not open."))?;
        let ee = x25519(&eph.x_sec, ec_pub).map_err(|_| Refused::new("The handshake did not open."))?;
        let ks = kem::mlkem_decaps(&self.secret.k_dk, ct_ks).map_err(|_| Refused::new("The handshake did not open."))?;
        let ms = kem::mceliece_decaps(&self.secret.m_sec, ct_ms).map_err(|_| Refused::new("The handshake did not open."))?;
        let ke = kem::mlkem_decaps(&eph.k_dk, ct_ke).map_err(|_| Refused::new("The handshake did not open."))?;
        let he = kem::hqc_decaps(&eph.h_sec, ct_he).map_err(|_| Refused::new("The handshake did not open."))?;
        let mut ss = Vec::with_capacity(224);
        ss.extend_from_slice(&es);
        ss.extend_from_slice(&ee);
        ss.extend_from_slice(&ks);
        ss.extend_from_slice(&ms);
        ss.extend_from_slice(&ke);
        ss.extend_from_slice(&he);
        ss.extend_from_slice(&self.psk);
        let (th1, prk, kid) = schedule(&ss, m1, m2a, gate)?;
        ss.zeroize();
        let plain = open_idbox(&kid, idbox, &th1)?;
        let cpub = &plain[..CPUB_LEN];
        let sig_e = &plain[CPUB_LEN..CPUB_LEN + ED_SIG];
        let sig_d = &plain[CPUB_LEN + ED_SIG..];
        let fp = connector_fingerprint(cpub);
        let mut allowed = subtle::Choice::from(0);
        for item in &self.authorized {
            allowed |= fp.ct_eq(item);
        }
        if !bool::from(allowed) {
            return Err(Refused::new(format!(
                "Connector {} is not authorized.",
                show_fingerprint("nc4", &fp)
            ))
            .into());
        }
        let mut message = Vec::with_capacity(SIG_PREFIX.len() + th1.len());
        message.extend_from_slice(SIG_PREFIX);
        message.extend_from_slice(&th1);
        ed25519_verify(&cpub[..crate::ED_LEN], &message, sig_e)?;
        mldsa_verify(&cpub[crate::ED_LEN..], &message, sig_d)?;
        let (k_c2l, k_l2c) = traffic(&prk, m1, m2);
        self.ephemeral = None;
        Ok((Session::listener(k_l2c, k_c2l), fp))
    }

    pub fn confirm(session: &mut Session) -> Result<Vec<u8>, ProtocolError> {
        session.seal(CONFIRM, b"")
    }
}

pub struct ConnectorHandshake {
    secret: ConnectorSecret,
    psk: Vec<u8>,
    lpub: Vec<u8>,
    keys: Option<([u8; 32], [u8; 32])>,
}

impl Drop for ConnectorHandshake {
    fn drop(&mut self) {
        self.psk.zeroize();
        if let Some((a, b)) = self.keys.as_mut() {
            a.zeroize();
            b.zeroize();
        }
    }
}

impl ConnectorHandshake {
    pub fn new(secret: ConnectorSecret, psk: Vec<u8>, lpub: Vec<u8>) -> Result<Self, ProtocolError> {
        if psk.len() != PSK_LEN {
            return Err(ProtocolError::new("The shared key must be 32 bytes."));
        }
        if lpub.len() != crate::LPUB_LEN {
            return Err(ProtocolError::new("A listener public key is 1046592 bytes."));
        }
        Ok(Self { secret, psk, lpub, keys: None })
    }

    pub fn respond(&mut self, m1: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if m1.len() != M1_LEN || &m1[..4] != crate::MAGIC || m1[4] != crate::VERSION {
            return Err(ProtocolError::new("The listener did not send a netcon version 4 hello."));
        }
        let mut at = 5 + 32;
        let fp_l = &m1[at..at + crate::FP_LEN];
        at += crate::FP_LEN;
        let ex_pub = &m1[at..at + X_LEN];
        at += X_LEN;
        let ek_pub = &m1[at..at + KEM_EK];
        let eh_pub = &m1[at + KEM_EK..];
        let expected = listener_fingerprint(&self.lpub);
        if !bool::from(fp_l.ct_eq(&expected)) {
            return Err(ProtocolError::new(format!(
                "The listener presented {}, not {} from the listener key file.",
                show_fingerprint("nl4", fp_l),
                show_fingerprint("nl4", &expected)
            )));
        }
        let lx_pub = &self.lpub[..X_LEN];
        let lk_ek = &self.lpub[X_LEN..X_LEN + KEM_EK];
        let lm_pub = &self.lpub[X_LEN + KEM_EK..];
        let (ec_pub, ec_sec) = random_x25519()?;
        let es = x25519(&ec_sec, lx_pub)?;
        let ee = x25519(&ec_sec, ex_pub)?;
        let (ct_ks, ks) = kem::mlkem_encaps(lk_ek)?;
        let (ct_ms, ms) = kem::mceliece_encaps(lm_pub)?;
        let (ct_ke, ke) = kem::mlkem_encaps(ek_pub)?;
        let (ct_he, he) = kem::hqc_encaps(eh_pub)?;
        let mut m2a = Vec::with_capacity(M2A_LEN);
        m2a.extend_from_slice(crate::MAGIC);
        m2a.push(crate::VERSION);
        m2a.extend_from_slice(&ec_pub);
        m2a.extend_from_slice(&ct_ks);
        m2a.extend_from_slice(&ct_ms);
        m2a.extend_from_slice(&ct_ke);
        m2a.extend_from_slice(&ct_he);
        let gate = gate_for(&self.psk, m1, &m2a);
        let mut ss = Vec::with_capacity(224);
        ss.extend_from_slice(&es);
        ss.extend_from_slice(&ee);
        ss.extend_from_slice(&ks);
        ss.extend_from_slice(&ms);
        ss.extend_from_slice(&ke);
        ss.extend_from_slice(&he);
        ss.extend_from_slice(&self.psk);
        let (th1, prk, kid) = schedule(&ss, m1, &m2a, &gate)?;
        ss.zeroize();
        let mut message = Vec::with_capacity(SIG_PREFIX.len() + th1.len());
        message.extend_from_slice(SIG_PREFIX);
        message.extend_from_slice(&th1);
        let cpub = self.secret.public_bytes()?;
        let sig_e = ed25519_sign(&self.secret.e_sec, &message)?;
        let sig_d = mldsa_sign(&self.secret.d_sec, &message)?;
        let mut id_plain = Vec::with_capacity(cpub.len() + sig_e.len() + sig_d.len());
        id_plain.extend_from_slice(&cpub);
        id_plain.extend_from_slice(&sig_e);
        id_plain.extend_from_slice(&sig_d);
        let idbox = seal_idbox(&kid, &id_plain, &th1)?;
        let mut m2 = m2a;
        m2.extend_from_slice(&gate);
        m2.extend_from_slice(&idbox);
        if idbox.len() != IDBOX_LEN || m2.len() != M2_LEN {
            return Err(ProtocolError::new("M2 is 25165 bytes."));
        }
        self.keys = Some(traffic(&prk, m1, &m2));
        Ok(m2)
    }

    pub fn finish(&mut self, m3: &[u8]) -> Result<Session, ProtocolError> {
        let Some((k_c2l, k_l2c)) = self.keys.take() else {
            return Err(ProtocolError::new("respond() must run before finish()."));
        };
        let mut session = Session::connector(k_c2l, k_l2c);
        let (kind, _) = session.open(m3)?;
        if kind != CONFIRM {
            return Err(ProtocolError::new("The listener did not confirm the handshake."));
        }
        Ok(session)
    }
}

pub fn listener_keygen() -> Result<(ListenerSecret, Vec<u8>), ProtocolError> {
    let (_public, x_sec) = random_x25519()?;
    let (k_ek, k_dk) = kem::mlkem_keygen()?;
    let (m_pub, m_sec) = kem::mceliece_keygen()?;
    let mut lpub = Vec::with_capacity(crate::LPUB_LEN);
    lpub.extend_from_slice(&x25519_public(&x_sec)?);
    lpub.extend_from_slice(&k_ek);
    lpub.extend_from_slice(&m_pub);
    let fp = listener_fingerprint(&lpub);
    Ok((
        ListenerSecret { x_sec, k_dk, m_sec, fp },
        lpub,
    ))
}

pub fn connector_keygen() -> Result<ConnectorSecret, ProtocolError> {
    let mut e_sec = vec![0u8; 32];
    fill_random(&mut e_sec)?;
    let (d_pub, d_sec) = mldsa_keygen()?;
    Ok(ConnectorSecret { e_sec, d_sec, d_pub })
}

fn mldsa_keygen() -> Result<(Vec<u8>, Vec<u8>), ProtocolError> {
    let mut seed = [0u8; 32];
    fill_random(&mut seed)?;
    let pair = libcrux_ml_dsa::ml_dsa_87::generate_key_pair(seed);
    seed.zeroize();
    Ok((pair.verification_key.as_slice().to_vec(), pair.signing_key.as_slice().to_vec()))
}

fn split_m2a(m2a: &[u8]) -> Result<(&[u8], &[u8], &[u8], &[u8], &[u8]), ProtocolError> {
    let mut at: usize = 5;
    let mut take = |size: usize| -> Result<&[u8], ProtocolError> {
        let end = at.checked_add(size).ok_or_else(|| ProtocolError::new("M2a is truncated."))?;
        if end > m2a.len() {
            return Err(ProtocolError::new("M2a is truncated."));
        }
        let part = &m2a[at..end];
        at = end;
        Ok(part)
    };
    Ok((take(X_LEN)?, take(KEM_CT)?, take(MCE_CT)?, take(KEM_CT)?, take(HQC_CT)?))
}

fn open_idbox(kid: &[u8; 32], idbox: &[u8], th1: &[u8]) -> Result<Vec<u8>, Refused> {
    let cipher = ChaCha20Poly1305::new(kid.into());
    cipher
        .decrypt(&Nonce::from([0u8; 12]), Payload { msg: idbox, aad: th1 })
        .map_err(|_| Refused::new("The handshake did not open."))
}

fn seal_idbox(kid: &[u8; 32], plain: &[u8], th1: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let cipher = ChaCha20Poly1305::new(kid.into());
    cipher
        .encrypt(&Nonce::from([0u8; 12]), Payload { msg: plain, aad: th1 })
        .map_err(|_| ProtocolError::new("The identity box could not be sealed."))
}
