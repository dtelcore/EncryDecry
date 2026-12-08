use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use zeroize::Zeroize;

use crate::error::ProtocolError;
use crate::kdf::hkdf;
use crate::{CLOSE, CONFIRM, DATA, MAX_DATA, PAD, RECORD_LEN, RECORD_PLAIN, REKEY_EVERY};

const RECORD_AAD: &[u8] = b"netcon-v4 record";

struct Direction {
    key: [u8; 32],
    counter: u64,
}

impl Direction {
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.counter.to_be_bytes());
        nonce
    }

    fn advance(&mut self) {
        self.counter += 1;
        if self.counter == REKEY_EVERY as u64 {
            let next = hkdf(&self.key, b"", b"netcon-v4 rekey", 32);
            self.key.copy_from_slice(&next);
            self.counter = 0;
        }
    }
}

impl Drop for Direction {
    fn drop(&mut self) {
        self.key.zeroize();
        self.counter = 0;
    }
}

pub struct Session {
    send: Direction,
    recv: Direction,
    role: Role,
    sent: u64,
    received: u64,
    broken: bool,
    pub sent_close: bool,
    pub peer_closed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Listener,
    Connector,
}

impl Session {
    pub fn listener(send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        Self::new(send_key, recv_key, Role::Listener)
    }

    pub fn connector(send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        Self::new(send_key, recv_key, Role::Connector)
    }

    fn new(send_key: [u8; 32], recv_key: [u8; 32], role: Role) -> Self {
        Self {
            send: Direction { key: send_key, counter: 0 },
            recv: Direction { key: recv_key, counter: 0 },
            role,
            sent: 0,
            received: 0,
            broken: false,
            sent_close: false,
            peer_closed: false,
        }
    }

    pub fn seal(&mut self, kind: u8, data: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if self.broken {
            return Err(ProtocolError::new("This session has failed."));
        }
        if self.sent_close {
            return Err(ProtocolError::new("This side already closed."));
        }
        if kind != DATA && kind != CLOSE && kind != CONFIRM && kind != PAD {
            return Err(ProtocolError::new("Unknown record type."));
        }
        if kind != DATA && !data.is_empty() {
            return Err(ProtocolError::new("Only a data record carries bytes."));
        }
        if data.len() > MAX_DATA {
            return Err(ProtocolError::new(format!("A record carries at most {MAX_DATA} bytes.")));
        }
        let confirm_slot = self.role == Role::Listener && self.sent == 0;
        if (kind == CONFIRM) != confirm_slot {
            return Err(ProtocolError::new("The listener's first record confirms, and no other record does."));
        }
        let mut plain = vec![0u8; RECORD_PLAIN];
        plain[0] = kind;
        let len = (data.len() as u16).to_be_bytes();
        plain[1] = len[0];
        plain[2] = len[1];
        plain[3..3 + data.len()].copy_from_slice(data);
        let cipher = ChaCha20Poly1305::new((&self.send.key).into());
        let nonce = Nonce::from(self.send.nonce());
        let record = cipher
            .encrypt(&nonce, Payload { msg: &plain, aad: RECORD_AAD })
            .map_err(|_| ProtocolError::new("A record could not be sealed."))?;
        plain.zeroize();
        self.send.advance();
        self.sent += 1;
        if kind == CLOSE {
            self.sent_close = true;
        }
        if record.len() != RECORD_LEN {
            return Err(ProtocolError::new("A record is 4096 bytes."));
        }
        Ok(record)
    }

    pub fn open(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>), ProtocolError> {
        if self.broken {
            return Err(ProtocolError::new("This session has failed."));
        }
        match self.open_inner(record) {
            Ok(opened) => Ok(opened),
            Err(err) => {
                self.broken = true;
                Err(err)
            }
        }
    }

    fn open_inner(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>), ProtocolError> {
        if record.len() != RECORD_LEN {
            return Err(ProtocolError::new("A record is 4096 bytes."));
        }
        if self.peer_closed {
            return Err(ProtocolError::new("The peer sent a record after closing."));
        }
        let cipher = ChaCha20Poly1305::new((&self.recv.key).into());
        let nonce = Nonce::from(self.recv.nonce());
        let mut plain = cipher
            .decrypt(&nonce, Payload { msg: record, aad: RECORD_AAD })
            .map_err(|_| ProtocolError::new("A record was rejected."))?;
        let kind = plain[0];
        let length = u16::from_be_bytes([plain[1], plain[2]]) as usize;
        if (kind != DATA && kind != CLOSE && kind != CONFIRM && kind != PAD) || length > MAX_DATA {
            plain.zeroize();
            return Err(ProtocolError::new("A record was rejected."));
        }
        if kind != DATA && length != 0 {
            plain.zeroize();
            return Err(ProtocolError::new("A record was rejected."));
        }
        if plain[3 + length..].iter().any(|byte| *byte != 0) {
            plain.zeroize();
            return Err(ProtocolError::new("A record was rejected."));
        }
        let first = self.received == 0;
        if self.role == Role::Connector && first && kind != CONFIRM {
            plain.zeroize();
            return Err(ProtocolError::new("The listener did not confirm the handshake."));
        }
        if kind == CONFIRM && !(self.role == Role::Connector && first) {
            plain.zeroize();
            return Err(ProtocolError::new("A record was rejected."));
        }
        self.recv.advance();
        self.received += 1;
        if kind == CLOSE {
            self.peer_closed = true;
        }
        let data = plain[3..3 + length].to_vec();
        plain.zeroize();
        Ok((kind, data))
    }
}
