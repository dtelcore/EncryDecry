//! Primitive wrappers.
//!
//! ML-KEM-1024 and ML-DSA-87 go through libcrux on serialized keys.
//! Classic McEliece 6688128 and HQC-256 go through backbone 0.2.0, the crates
//! inside Python pqcrypto 1.0.0.

use backbone_hqc::hqc256;
use backbone_hqc::params::Params as _;
use backbone_mceliece::mceliece6688128;
use backbone_mceliece::params::Params as _;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use libcrux_ml_dsa::ml_dsa_87::{self, MLDSA87Signature, MLDSA87SigningKey, MLDSA87VerificationKey};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::error::{ProtocolError, Refused};
use crate::keys::fill_random;
use crate::{DSA_PK, DSA_SIG, DSA_SK, HQC_CT, HQC_PK, HQC_SK, KEM_CT, KEM_DK, KEM_EK, MCE_CT, MCE_PK, MCE_SK, SIG_CONTEXT};

pub fn assert_pq_sizes() {
    assert_eq!(MlKem1024PublicKey::len(), KEM_EK, "ML-KEM-1024 public key");
    assert_eq!(MlKem1024PrivateKey::len(), KEM_DK, "ML-KEM-1024 secret key");
    assert_eq!(MlKem1024Ciphertext::len(), KEM_CT, "ML-KEM-1024 ciphertext");
    assert_eq!(backbone_hqc::params::Hqc256::PK_BYTES, HQC_PK, "HQC-256 public key");
    assert_eq!(backbone_hqc::params::Hqc256::SK_BYTES, HQC_SK, "HQC-256 secret key");
    assert_eq!(backbone_hqc::params::Hqc256::CT_BYTES, HQC_CT, "HQC-256 ciphertext");
    assert_eq!(backbone_mceliece::params::McEliece6688128Params::PK_BYTES, MCE_PK, "McEliece public key");
    assert_eq!(backbone_mceliece::params::McEliece6688128Params::SK_BYTES, MCE_SK, "McEliece secret key");
    assert_eq!(backbone_mceliece::params::McEliece6688128Params::CT_BYTES, MCE_CT, "McEliece ciphertext");
    assert_eq!(MLDSA87VerificationKey::len(), DSA_PK, "ML-DSA-87 public key");
    assert_eq!(MLDSA87SigningKey::len(), DSA_SK, "ML-DSA-87 secret key");
    assert_eq!(MLDSA87Signature::len(), DSA_SIG, "ML-DSA-87 signature");
}

pub fn x25519(secret: &[u8], public: &[u8]) -> Result<[u8; 32], ProtocolError> {
    let secret: [u8; 32] = to_array(secret, "X25519 secret")?;
    let public: [u8; 32] = to_array(public, "X25519 public key")?;
    let scalar = StaticSecret::from(secret);
    let shared = scalar.diffie_hellman(&PublicKey::from(public));
    let bytes = shared.to_bytes();
    if bytes.ct_eq(&[0u8; 32]).into() {
        return Err(ProtocolError::new("X25519 produced zero."));
    }
    Ok(bytes)
}

pub fn x25519_public(secret: &[u8]) -> Result<[u8; 32], ProtocolError> {
    let secret: [u8; 32] = to_array(secret, "X25519 secret")?;
    Ok(PublicKey::from(&StaticSecret::from(secret)).to_bytes())
}

pub fn ed25519_public(secret: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let secret: [u8; 32] = to_array(secret, "Ed25519 secret")?;
    Ok(SigningKey::from_bytes(&secret).verifying_key().to_bytes().to_vec())
}

pub fn ed25519_sign(secret: &[u8], message: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let secret: [u8; 32] = to_array(secret, "Ed25519 secret")?;
    Ok(SigningKey::from_bytes(&secret).sign(message).to_bytes().to_vec())
}

pub fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Refused> {
    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| Refused::new("The connector signature did not verify."))?;
    let key = VerifyingKey::from_bytes(&public).map_err(|_| Refused::new("The connector signature did not verify."))?;
    let sig = Signature::from_slice(signature).map_err(|_| Refused::new("The connector signature did not verify."))?;
    key.verify(message, &sig).map_err(|_| Refused::new("The connector signature did not verify."))
}

pub fn mlkem_keygen() -> Result<(Vec<u8>, Vec<u8>), ProtocolError> {
    let mut seed = [0u8; 64];
    fill_random(&mut seed)?;
    let pair = mlkem1024::generate_key_pair(seed);
    seed.zeroize();
    Ok((pair.public_key().as_ref().to_vec(), pair.private_key().as_slice().to_vec()))
}

pub fn mlkem_encaps(ek: &[u8]) -> Result<(Vec<u8>, [u8; 32]), ProtocolError> {
    let pk = MlKem1024PublicKey::try_from(ek).map_err(|_| ProtocolError::new("The listener sent an unusable key."))?;
    if !mlkem1024::validate_public_key(&pk) {
        return Err(ProtocolError::new("The listener sent an unusable key."));
    }
    let mut coins = [0u8; 32];
    fill_random(&mut coins)?;
    let (ct, ss) = mlkem1024::encapsulate(&pk, coins);
    coins.zeroize();
    Ok((ct.as_ref().to_vec(), shared32(ss)))
}

pub fn mlkem_decaps(dk: &[u8], ct: &[u8]) -> Result<[u8; 32], ProtocolError> {
    let sk = MlKem1024PrivateKey::try_from(dk).map_err(|_| ProtocolError::new("ML-KEM secret key is the wrong length."))?;
    let wrapped = MlKem1024Ciphertext::try_from(ct).map_err(|_| ProtocolError::new("ML-KEM ciphertext is the wrong length."))?;
    Ok(shared32(mlkem1024::decapsulate(&sk, &wrapped)))
}

pub fn mceliece_keygen() -> Result<(Vec<u8>, Vec<u8>), ProtocolError> {
    let (pk, sk) = mceliece6688128::keygen().map_err(|_| ProtocolError::new("McEliece key generation failed."))?;
    Ok((pk.as_ref().to_vec(), sk.as_ref().to_vec()))
}

pub fn mceliece_encaps(pk: &[u8]) -> Result<(Vec<u8>, [u8; 32]), ProtocolError> {
    let key = mceliece6688128::PublicKey::from_bytes(pk).map_err(|_| ProtocolError::new("The listener sent an unusable key."))?;
    let enc = mceliece6688128::encaps(&key).map_err(|_| ProtocolError::new("The listener sent an unusable key."))?;
    Ok((enc.ciphertext.clone(), enc.shared_secret))
}

pub fn mceliece_decaps(sk: &[u8], ct: &[u8]) -> Result<[u8; 32], ProtocolError> {
    let key = mceliece6688128::SecretKey::from_bytes(sk).map_err(|_| ProtocolError::new("McEliece secret key is the wrong length."))?;
    mceliece6688128::decaps(&key, ct).map_err(|_| ProtocolError::new("McEliece decapsulation failed."))
}

pub fn hqc_keygen() -> Result<(Vec<u8>, Vec<u8>), ProtocolError> {
    let (pk, sk) = hqc256::keygen().map_err(|_| ProtocolError::new("HQC key generation failed."))?;
    Ok((pk.as_ref().to_vec(), sk.as_ref().to_vec()))
}

pub fn hqc_encaps(pk: &[u8]) -> Result<(Vec<u8>, [u8; 32]), ProtocolError> {
    let key = hqc256::PublicKey::from_bytes(pk).map_err(|_| ProtocolError::new("The listener sent an unusable key."))?;
    let enc = hqc256::encaps(&key).map_err(|_| ProtocolError::new("The listener sent an unusable key."))?;
    Ok((enc.ciphertext.clone(), enc.shared_secret))
}

pub fn hqc_decaps(sk: &[u8], ct: &[u8]) -> Result<[u8; 32], ProtocolError> {
    let key = hqc256::SecretKey::from_bytes(sk).map_err(|_| ProtocolError::new("HQC secret key is the wrong length."))?;
    hqc256::decaps(&key, ct).map_err(|_| ProtocolError::new("HQC decapsulation failed."))
}

pub fn mldsa_sign(sk: &[u8], message: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let key = signing_key(sk)?;
    let mut randomness = [0u8; 32];
    fill_random(&mut randomness)?;
    let signature = ml_dsa_87::sign(&key, message, SIG_CONTEXT, randomness)
        .map_err(|_| ProtocolError::new("ML-DSA signing failed."))?;
    randomness.zeroize();
    Ok(signature.as_slice().to_vec())
}

pub fn mldsa_verify(pk: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Refused> {
    let key = MLDSA87VerificationKey::new(to_array(pk, "ML-DSA public key").map_err(|_| Refused::new("The connector signature did not verify."))?);
    let sig = MLDSA87Signature::new(to_array(signature, "ML-DSA signature").map_err(|_| Refused::new("The connector signature did not verify."))?);
    ml_dsa_87::verify(&key, message, SIG_CONTEXT, &sig).map_err(|_| Refused::new("The connector signature did not verify."))
}

fn signing_key(sk: &[u8]) -> Result<MLDSA87SigningKey, ProtocolError> {
    Ok(MLDSA87SigningKey::new(to_array(sk, "ML-DSA secret key")?))
}

fn shared32(ss: impl AsRef<[u8]>) -> [u8; 32] {
    let bytes = ss.as_ref();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[..32]);
    out
}

fn to_array<const N: usize>(bytes: &[u8], label: &str) -> Result<[u8; N], ProtocolError> {
    bytes.try_into().map_err(|_| ProtocolError::new(format!("{label} is the wrong length.")))
}
