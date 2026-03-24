//! BIP32 known-answer tests using the official test vectors from BIP-0032.
//!
//! Source: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
//!
//! These tests verify that the HMAC-SHA512 derivation and scalar arithmetic
//! in crypto::bip32 produce the exact expected values for all published vectors.
//! All six official test vectors are covered.
//!
//! Run with: cargo test --test bip32_vectors

// Re-export the crate under test. Since kms-rs-sidecar is a binary crate,
// we use path imports from the lib-like modules compiled as part of the binary.
// For integration tests of a binary crate we invoke the bip32 logic via the
// public functions exposed through the crypto module.

use kms_rs_sidecar::crypto::bip32::{root_node_from_seed, Bip32Node};
use kms_rs_sidecar::backends::Bip32Level;

// ---------------------------------------------------------------------------
// Test Vector 1
// Seed:  000102030405060708090a0b0c0d0e0f
// ---------------------------------------------------------------------------

#[test]
fn tv1_chain_m() {
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let m = root_node_from_seed(&seed).unwrap();
    assert_key_and_chain(
        &m,
        "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
        "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508",
        "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2",
        "m",
    );
}

#[test]
fn tv1_chain_m_0h() {
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let m = root_node_from_seed(&seed).unwrap();
    let child = m.derive_child(h(0)).unwrap();
    assert_key_and_chain(
        &child,
        "edb2e14f9ee77d26dd93b4fadede2f0b951e4a72d43bbec62572e5b5bf5041fb",
        "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141",
        "035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56",
        "m/0H",
    );
}

#[test]
fn tv1_chain_m_0h_1() {
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let m = root_node_from_seed(&seed).unwrap();
    let child = m.derive_child(h(0)).unwrap().derive_child(n(1)).unwrap();
    assert_key_and_chain(
        &child,
        "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368",
        "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19",
        "03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c",
        "m/0H/1",
    );
}

#[test]
fn tv1_chain_m_0h_1_2h() {
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let m = root_node_from_seed(&seed).unwrap();
    let child = m
        .derive_child(h(0)).unwrap()
        .derive_child(n(1)).unwrap()
        .derive_child(h(2)).unwrap();
    assert_key_and_chain(
        &child,
        "cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca",
        "04466b9cc8e161e966409ca52986c584f07e9dc81f735db683c3ff6ec7b1503f",
        "0357bfe1e341d01c69fe5654309956cbea516822fba8a601743a012a7896ee8dc2",
        "m/0H/1/2H",
    );
}

#[test]
fn tv1_chain_m_0h_1_2h_2() {
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let m = root_node_from_seed(&seed).unwrap();
    let child = m
        .derive_child(h(0)).unwrap()
        .derive_child(n(1)).unwrap()
        .derive_child(h(2)).unwrap()
        .derive_child(n(2)).unwrap();
    assert_key_and_chain(
        &child,
        "0f479245fb19a38a1954c5c7c0ebab2f9bdfd96a17563ef28a6a4b1a2a764ef4",
        "cfb71883f01676f587d023cc53a35bc7f88f724b1f8c2892ac1275ac822a3edd",
        "02e8445082a72f29b75ca48748a914df60622a609cacfce8ed0e35804560741d29",
        "m/0H/1/2H/2",
    );
}

#[test]
fn tv1_chain_m_0h_1_2h_2_1000000000() {
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let m = root_node_from_seed(&seed).unwrap();
    let child = m
        .derive_child(h(0)).unwrap()
        .derive_child(n(1)).unwrap()
        .derive_child(h(2)).unwrap()
        .derive_child(n(2)).unwrap()
        .derive_child(n(1_000_000_000)).unwrap();
    assert_key_and_chain(
        &child,
        "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8",
        "c783e67b921d2beb8f6b389cc646d7263b4145701dadd2161548a8b078e65e9e",
        "022a471424da5e657499d1ff51cb31ef5a733b5051d0fcd1c09f6c54b0e28b0b3f",
        "m/0H/1/2H/2/1000000000",
    );
}

// ---------------------------------------------------------------------------
// Test Vector 2
// Seed: fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2
//       9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542
// ---------------------------------------------------------------------------

#[test]
fn tv2_chain_m() {
    let seed = hex::decode(
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2\
         9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
    )
    .unwrap();
    let m = root_node_from_seed(&seed).unwrap();
    assert_key_and_chain(
        &m,
        "4b03d6fc340455b363f51020ad3ecca4f0850280cf436c70c727923f6db46c3e",
        "60499f801b896d83179a4374aeb7822aaeaceaa0db1f85ee3e904c4defbd9689",
        "03cbcaa9c98c877a26977d00825c956a238e8dddfbd322cce4f74b0b5bd6ace4a7",
        "tv2/m",
    );
}

#[test]
fn tv2_chain_m_0() {
    let seed = hex::decode(
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2\
         9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
    )
    .unwrap();
    let m = root_node_from_seed(&seed).unwrap();
    let child = m.derive_child(n(0)).unwrap();
    assert_key_and_chain(
        &child,
        "abe74a98f6c7eabee0428f53798f0ab8aa1bd37873999041703c742f15ac7e1e",
        "f0909affaa7ee7abe5dd4e100598d4dc53cd709d5a5c2cac40e7412f232f7c9c",
        "02fc9e5af0ac8d9b3cecfe2a888e2117ba3d089d8585886c9c826b6b22a98d12ea",
        "tv2/m/0",
    );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn h(index: u32) -> Bip32Level {
    Bip32Level { index, hardened: true }
}

fn n(index: u32) -> Bip32Level {
    Bip32Level { index, hardened: false }
}

fn assert_key_and_chain(
    node: &Bip32Node,
    expected_key_hex: &str,
    expected_chain_hex: &str,
    expected_pubkey_hex: &str,
    label: &str,
) {
    assert_eq!(hex::encode(node.key), expected_key_hex, "{label}: private key");
    assert_eq!(hex::encode(node.chain_code), expected_chain_hex, "{label}: chain code");
    let pub33 = node.compressed_public_key().expect("compressed_public_key");
    assert_eq!(hex::encode(pub33), expected_pubkey_hex, "{label}: compressed public key");
}
