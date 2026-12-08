//! EncryDecry file seal version 2 and message bundle version 3.
//!
//! `src/encrydecry/hybrid.py` is the reference. This crate opens the same
//! containers. Version 1 files are refused.

mod error;
mod kem;
mod seal;

#[cfg(test)]
mod tests {
    #[test]
    fn mlkem768_sizes_match_the_hybrid_key() {
        crate::kem::assert_mlkem_sizes();
    }
}

pub use error::HybridError;
pub use kem::{
    ciphertext_preview, decapsulate_mlkem, generate_keypair, generate_shared_key, parse_private, parse_shared_key,
    ratchet_shared_key, RecordedKem,
};
pub use seal::{
    example_keys, open_bundle, open_file, run_experiment, seal_file, seal_file_recorded, seal_message,
    seal_message_recorded, HybridRun, RecordedSeal, BUNDLE_VERSION, FILE_VERSION,
};
