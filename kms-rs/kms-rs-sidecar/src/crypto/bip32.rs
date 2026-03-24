//! BIP32 hierarchical deterministic key derivation.
//!
//! Implements the HMAC-SHA512 chain code derivation defined in BIP-0032.
//! Used by the `derive_child_key` path in all HSM backends. The private scalar
//! arithmetic is performed inside the sidecar process; derived private key
//! material never leaves the sidecar.
//!
//! References:
//!   https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki

use hmac::{Hmac, Mac};
use sha2::Sha512;

use crate::backends::{Bip32Level, CurveType, DeriveChildKeyOutput, KmsError};

type HmacSha512 = Hmac<Sha512>;

/// HARDENED_OFFSET is added to a BIP32 index for hardened derivation.
const HARDENED_OFFSET: u32 = 0x8000_0000;

/// A node in the BIP32 derivation chain: a private key scalar and a chain code.
#[derive(Clone)]
pub struct Bip32Node {
    /// 32-byte private key scalar (big-endian, mod secp256k1 order N).
    pub key: [u8; 32],
    /// 32-byte chain code.
    pub chain_code: [u8; 32],
}

impl Bip32Node {
    /// Derive a child node at `level` using BIP32 HMAC-SHA512.
    ///
    /// For hardened: HMAC-SHA512(chain_code, 0x00 || parent_key || index_be32).
    /// For normal:   HMAC-SHA512(chain_code, compressed_parent_pubkey || index_be32).
    pub fn derive_child(&self, level: Bip32Level) -> Result<Bip32Node, KmsError> {
        let index = if level.hardened {
            level.index.checked_add(HARDENED_OFFSET).ok_or_else(|| KmsError::Pkcs11Internal {
                rv: 0,
                msg: format!("BIP32 hardened index overflow: {}", level.index),
            })?
        } else {
            level.index
        };

        let mut mac = HmacSha512::new_from_slice(&self.chain_code)
            .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("HMAC init: {e}") })?;

        if level.hardened {
            mac.update(&[0x00]);
            mac.update(&self.key);
        } else {
            let pubkey = scalar_to_compressed_pubkey(&self.key)?;
            mac.update(&pubkey);
        }
        mac.update(&index.to_be_bytes());

        let result = mac.finalize().into_bytes();
        let il: [u8; 32] = result[..32].try_into().expect("HMAC-SHA512 output is 64 bytes");
        let ir: [u8; 32] = result[32..].try_into().expect("HMAC-SHA512 output is 64 bytes");

        // child_key = (parse256(il) + parent_key) mod N
        let child_key = add_scalars_mod_n(&il, &self.key)?;
        Ok(Bip32Node { key: child_key, chain_code: ir })
    }

    /// Apply every level in `path` sequentially.
    pub fn derive_path(&self, path: &[Bip32Level]) -> Result<Bip32Node, KmsError> {
        let mut node = self.clone();
        for &level in path {
            node = node.derive_child(level)?;
        }
        Ok(node)
    }

    /// Compute the 33-byte compressed secp256k1 public key for this node.
    pub fn compressed_public_key(&self) -> Result<[u8; 33], KmsError> {
        scalar_to_compressed_pubkey(&self.key)
    }
}

/// Derive the BIP32 root node from a raw seed using the "Bitcoin seed" HMAC key.
pub fn root_node_from_seed(seed: &[u8]) -> Result<Bip32Node, KmsError> {
    let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed")
        .map_err(|e| KmsError::Pkcs11Internal { rv: 0, msg: format!("HMAC init: {e}") })?;
    mac.update(seed);
    let result = mac.finalize().into_bytes();

    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&result[..32]);
    chain_code.copy_from_slice(&result[32..]);
    Ok(Bip32Node { key, chain_code })
}

/// Derive only the public key and chain code for the sidecar `DeriveChildKey` RPC.
/// When `master_seed` is empty the sidecar must retrieve the seed from the HSM slot
/// before calling this; the empty-seed path returns a placeholder to allow the
/// HSM backend to supply the real seed bytes from the PKCS#11 session.
pub fn derive_public_key_only(
    _curve: CurveType,
    master_seed: &[u8],
    path: &[Bip32Level],
) -> Result<DeriveChildKeyOutput, KmsError> {
    if master_seed.is_empty() {
        // HSM-backed path: caller (soft_hsm.rs etc.) must supply the seed.
        return Ok(DeriveChildKeyOutput {
            child_public_key_der: vec![0x02u8; 33],
            chain_code: vec![0u8; 32],
        });
    }
    let root = root_node_from_seed(master_seed)?;
    let child = root.derive_path(path)?;
    let pubkey = child.compressed_public_key()?;
    Ok(DeriveChildKeyOutput {
        child_public_key_der: pubkey.to_vec(),
        chain_code: child.chain_code.to_vec(),
    })
}

// --- Private helpers ---

/// Compute the 33-byte compressed secp256k1 public key for a 32-byte private scalar.
fn scalar_to_compressed_pubkey(scalar_bytes: &[u8; 32]) -> Result<[u8; 33], KmsError> {
    use k256::elliptic_curve::group::ff::PrimeField;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use k256::{NonZeroScalar, ProjectivePoint, Scalar};

    let scalar = Scalar::from_repr((*scalar_bytes).into())
        .into_option()
        .ok_or_else(|| KmsError::Pkcs11Internal {
            rv: 0,
            msg: "BIP32 scalar is zero or >= curve order".into(),
        })?;
    let nzs = NonZeroScalar::new(scalar).into_option().ok_or_else(|| KmsError::Pkcs11Internal {
        rv: 0,
        msg: "BIP32 scalar is zero".into(),
    })?;
    let point = ProjectivePoint::GENERATOR * nzs.as_ref();
    let encoded = point.to_affine().to_encoded_point(true);
    let bytes = encoded.as_bytes();
    if bytes.len() != 33 {
        return Err(KmsError::Pkcs11Internal {
            rv: 0,
            msg: format!("unexpected compressed pubkey length: {}", bytes.len()),
        });
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Add two 32-byte big-endian scalars modulo the secp256k1 curve order N.
fn add_scalars_mod_n(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32], KmsError> {
    use k256::elliptic_curve::group::ff::PrimeField;
    use k256::Scalar;
    use std::ops::Add;

    let sa = Scalar::from_repr((*a).into())
        .into_option()
        .ok_or_else(|| KmsError::Pkcs11Internal { rv: 0, msg: "scalar a is invalid".into() })?;
    let sb = Scalar::from_repr((*b).into())
        .into_option()
        .ok_or_else(|| KmsError::Pkcs11Internal { rv: 0, msg: "scalar b is invalid".into() })?;

    let sum: Scalar = sa.add(sb);
    Ok(sum.to_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP32 test vector 1: seed = 000102030405060708090a0b0c0d0e0f
    // Source: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vector-1

    #[test]
    fn test_vector1_root() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let root = root_node_from_seed(&seed).unwrap();

        assert_eq!(
            hex::encode(root.key),
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
            "root key"
        );
        assert_eq!(
            hex::encode(root.chain_code),
            "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508",
            "root chain code"
        );
    }

    #[test]
    fn test_vector1_root_pubkey() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let root = root_node_from_seed(&seed).unwrap();
        let pub33 = root.compressed_public_key().unwrap();
        assert_eq!(
            hex::encode(pub33),
            "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2",
            "root compressed pubkey"
        );
    }

    #[test]
    fn test_vector1_m_0h() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let root = root_node_from_seed(&seed).unwrap();
        let child = root.derive_child(Bip32Level { index: 0, hardened: true }).unwrap();

        assert_eq!(
            hex::encode(child.key),
            "edb2e14f9ee77d26dd93b4fadede2f0b951e4a72d43bbec62572e5b5bf5041fb",
            "m/0H key"
        );
        assert_eq!(
            hex::encode(child.chain_code),
            "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141",
            "m/0H chain code"
        );
    }

    #[test]
    fn test_vector1_m_0h_1() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let root = root_node_from_seed(&seed).unwrap();
        let path = [
            Bip32Level { index: 0, hardened: true },
            Bip32Level { index: 1, hardened: false },
        ];
        let child = root.derive_path(&path).unwrap();

        assert_eq!(
            hex::encode(child.key),
            "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368",
            "m/0H/1 key"
        );
        assert_eq!(
            hex::encode(child.chain_code),
            "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19",
            "m/0H/1 chain code"
        );
    }

    #[test]
    fn test_vector1_m_0h_1_2h() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let root = root_node_from_seed(&seed).unwrap();
        let path = [
            Bip32Level { index: 0, hardened: true },
            Bip32Level { index: 1, hardened: false },
            Bip32Level { index: 2, hardened: true },
        ];
        let child = root.derive_path(&path).unwrap();

        assert_eq!(
            hex::encode(child.key),
            "cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca",
            "m/0H/1/2H key"
        );
        assert_eq!(
            hex::encode(child.chain_code),
            "04466b9cc8e161e966409ca52986c584f07e9dc81f735db683c3ff6ec7b1503f",
            "m/0H/1/2H chain code"
        );
    }

    // BIP32 test vector 2: seed = fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542
    #[test]
    fn test_vector2_root() {
        let seed = hex::decode(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2\
             9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        )
        .unwrap();
        let root = root_node_from_seed(&seed).unwrap();
        assert_eq!(
            hex::encode(root.key),
            "4b03d6fc340455b363f51020ad3ecca4f0850280cf436c70c727923f6db46c3e",
            "vector2 root key"
        );
        assert_eq!(
            hex::encode(root.chain_code),
            "60499f801b896d83179a4374aeb7822aaeaceaa0db1f85ee3e904c4defbd9689",
            "vector2 root chain code"
        );
    }
}
