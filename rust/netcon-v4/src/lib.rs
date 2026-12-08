//! Netcon version 4 protocol core.
//!
//! `build/releases/netcon-encrydecry/protocol.py` is the reference. This crate
//! is the constant-time-oriented core: secret compares use `subtle`, and
//! ephemeral secrets are zeroized on drop. It does not open sockets.

mod error;
mod handshake;
mod kdf;
mod kem;
mod keys;
mod session;

pub use error::{ProtocolError, Refused};
pub use handshake::{
    connector_keygen, listener_keygen, new_ephemeral, ConnectorHandshake, Ephemeral, ListenerHandshake,
};
pub use kdf::{gate_for, hkdf, schedule, traffic};
pub use keys::{
    connector_fingerprint, decode_listener_public, encode_connector_public, encode_listener_public,
    listener_fingerprint, new_psk, parse_fingerprint, parse_psk, show_fingerprint, ConnectorSecret, ListenerSecret,
};
pub use session::Session;

pub const MAGIC: &[u8; 4] = b"EDN4";
pub const VERSION: u8 = 4;

pub const X_LEN: usize = 32;
pub const KEM_EK: usize = 1568;
pub const KEM_DK: usize = 3168;
pub const KEM_CT: usize = 1568;
pub const KEM_EK_AT: usize = 1536;
pub const MCE_PK: usize = 1_044_992;
pub const MCE_SK: usize = 13_932;
pub const MCE_CT: usize = 208;
pub const HQC_PK: usize = 7237;
pub const HQC_SK: usize = 7333;
pub const HQC_CT: usize = 14_421;
pub const ED_LEN: usize = 32;
pub const ED_SIG: usize = 64;
pub const DSA_PK: usize = 2592;
pub const DSA_SK: usize = 4896;
pub const DSA_SIG: usize = 4627;
pub const PSK_LEN: usize = 32;
pub const FP_LEN: usize = 32;

pub const LPUB_LEN: usize = X_LEN + KEM_EK + MCE_PK;
pub const LSEC_LEN: usize = X_LEN + KEM_DK + MCE_SK + FP_LEN;
pub const CPUB_LEN: usize = ED_LEN + DSA_PK;
pub const CSEC_LEN: usize = ED_LEN + DSA_SK + DSA_PK;

pub const M1_LEN: usize = 4 + 1 + 32 + FP_LEN + X_LEN + KEM_EK + HQC_PK;
pub const M2A_LEN: usize = 4 + 1 + X_LEN + KEM_CT + MCE_CT + KEM_CT + HQC_CT;
pub const GATE_LEN: usize = 32;
pub const IDBOX_LEN: usize = CPUB_LEN + ED_SIG + DSA_SIG + 16;
pub const M2_LEN: usize = M2A_LEN + GATE_LEN + IDBOX_LEN;

pub const RECORD_LEN: usize = 4096;
pub const RECORD_PLAIN: usize = RECORD_LEN - 16;
pub const MAX_DATA: usize = RECORD_PLAIN - 3;
pub const REKEY_EVERY: usize = 1024;

pub const DATA: u8 = 0;
pub const CLOSE: u8 = 1;
pub const CONFIRM: u8 = 2;
pub const PAD: u8 = 3;

pub const SIG_CONTEXT: &[u8] = b"netcon-v4";

/// Panic if a crate's parameter set is not the one in docs/netcon-v4.md.
pub fn assert_primitive_sizes() {
    kem::assert_pq_sizes();
}
