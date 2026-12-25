//! Ristretto255 VOPRF with batch DLEQ proofs (RFC 9497 style).
//! Blind Schnorr is intentionally not used.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::constants::{
    DLEQ_DST, HASH_TO_GROUP_DST, POINT_LEN, SCALAR_LEN, TOKEN_LEN, VOPRF_SK_DST,
};
use super::rng;
use crate::acl::constant_time_eq;
use crate::error::{Error, Result};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VoprfSecret {
    bytes: [u8; SCALAR_LEN],
}

impl VoprfSecret {
    pub fn from_scalar(scalar: Scalar) -> Self {
        Self {
            bytes: scalar.to_bytes(),
        }
    }

    pub fn scalar(&self) -> Scalar {
        Scalar::from_bytes_mod_order(self.bytes)
    }

    pub fn public_key(&self) -> [u8; POINT_LEN] {
        (self.scalar() * RISTRETTO_BASEPOINT_POINT)
            .compress()
            .to_bytes()
    }
}

pub fn derive_epoch_secret(
    master: &[u8; 32],
    namespace: &str,
    cap: &str,
    epoch: u64,
) -> VoprfSecret {
    let mut hasher = blake3::Hasher::new();
    hasher.update(VOPRF_SK_DST);
    hasher.update(master);
    hasher.update(namespace.as_bytes());
    hasher.update(&[0xff]);
    hasher.update(cap.as_bytes());
    hasher.update(&[0xff]);
    hasher.update(&epoch.to_le_bytes());
    let mut wide = [0u8; 64];
    hasher.finalize_xof().fill(&mut wide);
    let secret = VoprfSecret::from_scalar(Scalar::from_bytes_mod_order_wide(&wide));
    wide.zeroize();
    secret
}

pub fn hash_to_group(token: &[u8; TOKEN_LEN]) -> RistrettoPoint {
    let mut hasher = Sha512::new();
    hasher.update(HASH_TO_GROUP_DST);
    hasher.update(token);
    let digest = hasher.finalize();
    let mut uniform = [0u8; 64];
    uniform.copy_from_slice(&digest);
    RistrettoPoint::from_uniform_bytes(&uniform)
}

pub fn random_scalar() -> Result<Scalar> {
    let mut wide = [0u8; 64];
    rng::fill(&mut wide)?;
    let scalar = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    if scalar == Scalar::ZERO {
        return random_scalar();
    }
    Ok(scalar)
}

pub fn compress_point(point: &RistrettoPoint) -> [u8; POINT_LEN] {
    point.compress().to_bytes()
}

pub fn decompress_point(bytes: &[u8; POINT_LEN]) -> Result<RistrettoPoint> {
    CompressedRistretto::from_slice(bytes)
        .map_err(|_| Error::Message("invalid ristretto encoding".to_string()))?
        .decompress()
        .ok_or_else(|| Error::Message("invalid ristretto point".to_string()))
}

pub fn evaluate_point(secret: &VoprfSecret, blinded: &RistrettoPoint) -> RistrettoPoint {
    secret.scalar() * blinded
}

pub fn unblind(blind: &Scalar, evaluated: &RistrettoPoint) -> Result<RistrettoPoint> {
    if *blind == Scalar::ZERO {
        return Err(Error::Message("invalid blinding scalar".to_string()));
    }
    Ok(blind.invert() * evaluated)
}

pub fn verify_unblinded(
    secret: &VoprfSecret,
    token: &[u8; TOKEN_LEN],
    unblinded: &[u8; POINT_LEN],
) -> bool {
    let expected = compress_point(&evaluate_point(secret, &hash_to_group(token)));
    constant_time_eq(&expected, unblinded)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DleqProof {
    pub challenge: [u8; SCALAR_LEN],
    pub response: [u8; SCALAR_LEN],
}

pub fn prove_batch(
    secret: &VoprfSecret,
    blinded: &[RistrettoPoint],
    evaluated: &[RistrettoPoint],
) -> Result<DleqProof> {
    if blinded.len() != evaluated.len() || blinded.is_empty() {
        return Err(Error::Message("invalid DLEQ batch".to_string()));
    }
    let k = random_scalar()?;
    let pk = secret.scalar() * RISTRETTO_BASEPOINT_POINT;
    let a = k * RISTRETTO_BASEPOINT_POINT;
    let b: Vec<RistrettoPoint> = blinded.iter().map(|m| k * m).collect();
    let challenge = batch_challenge(&pk, blinded, evaluated, &a, &b);
    let response = k + challenge * secret.scalar();
    Ok(DleqProof {
        challenge: challenge.to_bytes(),
        response: response.to_bytes(),
    })
}

pub fn verify_batch(
    public_key: &[u8; POINT_LEN],
    blinded: &[RistrettoPoint],
    evaluated: &[RistrettoPoint],
    proof: &DleqProof,
) -> Result<()> {
    if blinded.len() != evaluated.len() || blinded.is_empty() {
        return Err(Error::Message("invalid DLEQ batch".to_string()));
    }
    let pk = decompress_point(public_key)?;
    if pk == RistrettoPoint::identity() {
        return Err(Error::Message("invalid VOPRF public key".to_string()));
    }
    for point in blinded.iter().chain(evaluated.iter()) {
        if *point == RistrettoPoint::identity() {
            return Err(Error::Message("identity point in DLEQ batch".to_string()));
        }
    }
    let challenge = Scalar::from_canonical_bytes(proof.challenge)
        .into_option()
        .ok_or_else(|| Error::Message("invalid DLEQ challenge".to_string()))?;
    let response = Scalar::from_canonical_bytes(proof.response)
        .into_option()
        .ok_or_else(|| Error::Message("invalid DLEQ response".to_string()))?;
    let a = response * RISTRETTO_BASEPOINT_POINT - challenge * pk;
    let b: Vec<RistrettoPoint> = blinded
        .iter()
        .zip(evaluated.iter())
        .map(|(m, z)| response * m - challenge * z)
        .collect();
    let expected = batch_challenge(&pk, blinded, evaluated, &a, &b);
    if constant_time_eq(&expected.to_bytes(), &proof.challenge) {
        Ok(())
    } else {
        Err(Error::Message("DLEQ proof rejected".to_string()))
    }
}

fn batch_challenge(
    pk: &RistrettoPoint,
    blinded: &[RistrettoPoint],
    evaluated: &[RistrettoPoint],
    a: &RistrettoPoint,
    b: &[RistrettoPoint],
) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(DLEQ_DST);
    hasher.update(pk.compress().as_bytes());
    hasher.update((blinded.len() as u32).to_le_bytes());
    for point in blinded {
        hasher.update(point.compress().as_bytes());
    }
    for point in evaluated {
        hasher.update(point.compress().as_bytes());
    }
    hasher.update(a.compress().as_bytes());
    for point in b {
        hasher.update(point.compress().as_bytes());
    }
    let digest = hasher.finalize();
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    Scalar::from_bytes_mod_order_wide(&wide)
}

pub fn nullifier(namespace: &str, epoch: u64, token: &[u8; TOKEN_LEN]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(super::constants::NULLIFIER_DST);
    hasher.update(namespace.as_bytes());
    hasher.update(&[0xff]);
    hasher.update(&epoch.to_le_bytes());
    hasher.update(token);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_unblind_and_verify_roundtrip() {
        let master = [7u8; 32];
        let secret = derive_epoch_secret(&master, "notes", "read", 3);
        let pk = secret.public_key();
        let token = [9u8; 32];
        let blind = random_scalar().unwrap();
        let blinded = blind * hash_to_group(&token);
        let evaluated = evaluate_point(&secret, &blinded);
        let proof = prove_batch(&secret, &[blinded], &[evaluated]).unwrap();
        verify_batch(&pk, &[blinded], &[evaluated], &proof).unwrap();
        let unblinded = compress_point(&unblind(&blind, &evaluated).unwrap());
        assert!(verify_unblinded(&secret, &token, &unblinded));
    }

    #[test]
    fn tampered_dleq_and_wrong_key_are_rejected() {
        let master = [7u8; 32];
        let secret = derive_epoch_secret(&master, "notes", "read", 3);
        let other = derive_epoch_secret(&master, "notes", "read", 4);
        let token = [9u8; 32];
        let blind = random_scalar().unwrap();
        let blinded = blind * hash_to_group(&token);
        let evaluated = evaluate_point(&secret, &blinded);
        let mut proof = prove_batch(&secret, &[blinded], &[evaluated]).unwrap();
        proof.response[0] ^= 0x5a;
        assert!(verify_batch(&secret.public_key(), &[blinded], &[evaluated], &proof).is_err());
        let proof = prove_batch(&secret, &[blinded], &[evaluated]).unwrap();
        assert!(verify_batch(&other.public_key(), &[blinded], &[evaluated], &proof).is_err());
    }
}
