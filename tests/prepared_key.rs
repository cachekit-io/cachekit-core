//! Prepared keys: the protocol's encryption vectors through every read path, and the
//! caller-buffer contract.
//!
//! Fixture provenance: vendored from
//! <https://github.com/cachekit-io/protocol> `test-vectors/encryption.json`
//! at commit `b1b1679d92751ae090afcdab52826299ba3bc977`, integrity-pinned by
//! sha256 below. To update: copy the file from a newer protocol ref, update
//! `FIXTURE_SHA256` and this comment's commit hash together.
//!
//! These read with the public API. `src/encryption/prepared_key.rs` seals the same
//! vectors under their own nonces, which the public API does not accept.
//!
//! Runs natively and on wasm32, where the AES backend is a different crate:
//! `cargo test --target wasm32-unknown-unknown --features wasm --test prepared_key`.

#![cfg(feature = "encryption")]

use cachekit_core::encryption::key_derivation::key_fingerprint;
use cachekit_core::{
    derive_domain_key, EncryptionError, Keyring, PreparedKey, TenantKeyring,
    ZeroKnowledgeEncryptor, CIPHERTEXT_OVERHEAD,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test;

const FIXTURE: &str = include_str!("vectors/encryption.json");
const FIXTURE_SHA256: &str = "1a8a3735408675bf9660ce1372f77723a9ffda8084010fa52eb756a330961589"; // pragma: allowlist secret

const K1: [u8; 32] = [0x11; 32];
const K2: [u8; 32] = [0x22; 32];
const TENANT: &str = "tenant-123";
const AAD: &[u8] = b"aad";

fn text(value: &Value) -> &str {
    value.as_str().expect("fixture field must be a string")
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).expect("fixture field must be hex")
}

fn ring(current: &[u8], previous: &[&[u8]], tenant: &str) -> TenantKeyring {
    Keyring::new(current, previous)
        .unwrap()
        .for_tenant(tenant)
        .unwrap()
}

/// Every vector in `rows` opens to its plaintext under `master`'s key for `tenant`, through
/// each prepared read.
fn check_rows(master: &[u8], tenant: &str, fingerprint: &Value, rows: &[Value]) {
    let encryptor = ZeroKnowledgeEncryptor::new().unwrap();
    let derived = derive_domain_key(master, "encryption", tenant.as_bytes()).unwrap();
    assert_eq!(
        hex::encode(key_fingerprint(&derived)),
        text(fingerprint),
        "derived key, tenant {tenant}"
    );
    let key = PreparedKey::new(&derived).unwrap();
    let ring = ring(master, &[], tenant);

    assert!(!rows.is_empty(), "no vectors for tenant {tenant}");
    for row in rows {
        let name = text(&row["name"]);
        let plaintext = bytes(&row["plaintext_hex"]);
        let ciphertext = bytes(&row["ciphertext_hex"]);
        let aad = bytes(&row["aad_hex"]);

        let opened = encryptor.decrypt_prepared(&ciphertext, &key, &aad).unwrap();
        assert_eq!(opened, plaintext, "[{name}] decrypt_prepared");
        let opened = encryptor
            .decrypt_aes_gcm(&ciphertext, &derived, &aad)
            .unwrap();
        assert_eq!(opened, plaintext, "[{name}] decrypt_aes_gcm");

        let mut out = vec![0xEE; plaintext.len()];
        encryptor
            .decrypt_into(&ciphertext, &key, &aad, &mut out)
            .unwrap();
        assert_eq!(out, plaintext, "[{name}] decrypt_into");

        let opened = ring.decrypt(&encryptor, &ciphertext, &aad).unwrap();
        assert_eq!(opened, plaintext, "[{name}] TenantKeyring::decrypt");
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn protocol_vectors_open_through_every_read_path() {
    assert_eq!(hex::encode(Sha256::digest(FIXTURE)), FIXTURE_SHA256);
    let doc: Value = serde_json::from_str(FIXTURE).unwrap();
    let master = bytes(&doc["master_key_hex"]);

    for section in [&doc, &doc["default_tenant"]] {
        check_rows(
            &master,
            text(&section["tenant_id"]),
            &section["derived_key_fingerprint_hex"],
            section["vectors"].as_array().unwrap(),
        );
    }

    // Each rotation vector names the master key that wrote it, and a ring holding
    // that key second serves it from entry 1.
    let rotation = &doc["keyring"];
    let tenant = text(&rotation["tenant_id"]);
    let encryptor = ZeroKnowledgeEncryptor::new().unwrap();
    for entry in rotation["entries"].as_array().unwrap() {
        let rows: Vec<Value> = rotation["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["encrypted_with"] == entry["id"])
            .cloned()
            .collect();
        let master = bytes(&entry["master_key_hex"]);
        check_rows(
            &master,
            tenant,
            &entry["derived_key_fingerprint_hex"],
            &rows,
        );

        let rotated = ring(&[0x77; 32], &[&master], tenant);
        for row in &rows {
            let plaintext = bytes(&row["plaintext_hex"]);
            let (ciphertext, aad) = (bytes(&row["ciphertext_hex"]), bytes(&row["aad_hex"]));
            let mut out = vec![0; plaintext.len()];
            let index = rotated
                .decrypt_into(&encryptor, &ciphertext, &aad, &mut out)
                .unwrap();
            assert_eq!((out, index), (plaintext, 1));
        }
    }
}

/// Whatever seals, everything opens, at the sizes around an AES block and past ring's
/// bulk paths.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_writer_is_read_by_every_reader() {
    let encryptor = ZeroKnowledgeEncryptor::new().unwrap();
    let derived = derive_domain_key(&K2, "encryption", TENANT.as_bytes()).unwrap();
    let key = PreparedKey::new(&derived).unwrap();
    let ring = ring(&K2, &[&K1], TENANT);

    for len in [0usize, 1, 15, 16, 17, 1024, 65_537] {
        let plaintext: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
        let mut direct = vec![0xEE; len + CIPHERTEXT_OVERHEAD];
        encryptor
            .encrypt_into(&plaintext, &key, AAD, &mut direct)
            .unwrap();
        let mut bound = vec![0xEE; len + CIPHERTEXT_OVERHEAD];
        ring.encrypt_into(&encryptor, &plaintext, AAD, &mut bound)
            .unwrap();
        let sealed = [
            encryptor
                .encrypt_aes_gcm(&plaintext, &derived, AAD)
                .unwrap(),
            encryptor.encrypt_prepared(&plaintext, &key, AAD).unwrap(),
            ring.encrypt(&encryptor, &plaintext, AAD).unwrap(),
            direct,
            bound,
        ];

        for (writer, ciphertext) in sealed.iter().enumerate() {
            let at = format!("writer {writer}, len {len}");
            assert_eq!(ciphertext.len(), len + CIPHERTEXT_OVERHEAD, "{at}");
            let mut into = vec![0xEE; len];
            encryptor
                .decrypt_into(ciphertext, &key, AAD, &mut into)
                .unwrap();
            let mut at_into = vec![0xEE; len];
            ring.decrypt_at_into(0, &encryptor, ciphertext, AAD, &mut at_into)
                .unwrap();
            for opened in [
                encryptor
                    .decrypt_aes_gcm(ciphertext, &derived, AAD)
                    .unwrap(),
                encryptor.decrypt_prepared(ciphertext, &key, AAD).unwrap(),
                ring.decrypt(&encryptor, ciphertext, AAD).unwrap(),
                into,
                at_into,
            ] {
                assert!(opened == plaintext, "{at}");
            }
        }
    }
}

/// Reusing a key must not reuse a nonce: every writer draws from the one counter.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn prepared_writers_share_one_nonce_sequence() {
    let encryptor = ZeroKnowledgeEncryptor::new().unwrap();
    let derived = derive_domain_key(&K2, "encryption", TENANT.as_bytes()).unwrap();
    let key = PreparedKey::new(&derived).unwrap();
    let ring = ring(&K2, &[], TENANT);
    let mut out = [0u8; 1 + CIPHERTEXT_OVERHEAD];

    let mut nonces = Vec::new();
    for _ in 0..3 {
        nonces.push(encryptor.encrypt_aes_gcm(b"x", &derived, AAD).unwrap()[..12].to_vec());
        nonces.push(encryptor.encrypt_prepared(b"x", &key, AAD).unwrap()[..12].to_vec());
        nonces.push(ring.encrypt(&encryptor, b"x", AAD).unwrap()[..12].to_vec());
        encryptor.encrypt_into(b"x", &key, AAD, &mut out).unwrap();
        nonces.push(out[..12].to_vec());
        ring.encrypt_into(&encryptor, b"x", AAD, &mut out).unwrap();
        nonces.push(out[..12].to_vec());
    }

    let expected: Vec<Vec<u8>> = (0..15u32)
        .map(|counter| {
            let id = encryptor.get_instance_id().to_be_bytes();
            [id.as_slice(), &counter.to_be_bytes()].concat()
        })
        .collect();
    assert_eq!(nonces, expected);
}

/// Writes use the current key, never a decrypt-only one.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn keyring_encrypts_under_the_current_key_only() {
    let encryptor = ZeroKnowledgeEncryptor::new().unwrap();
    let rotated = ring(&K2, &[&K1], TENANT);
    let mut into = vec![0; 5 + CIPHERTEXT_OVERHEAD];
    rotated
        .encrypt_into(&encryptor, b"fresh", AAD, &mut into)
        .unwrap();

    for ciphertext in [rotated.encrypt(&encryptor, b"fresh", AAD).unwrap(), into] {
        let (plaintext, index) = rotated
            .decrypt_indexed(&encryptor, &ciphertext, AAD)
            .unwrap();
        assert_eq!((plaintext.as_slice(), index), (b"fresh".as_slice(), 0));
        assert!(matches!(
            ring(&K1, &[], TENANT).decrypt(&encryptor, &ciphertext, AAD),
            Err(EncryptionError::AuthenticationFailed)
        ));
    }
}

/// A wrong-size buffer is refused before anything happens: no nonce spent, no byte written,
/// and an error a keyring does not retry or report as a wrong key.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wrong_buffer_length_is_refused_untouched() {
    let encryptor = ZeroKnowledgeEncryptor::new().unwrap();
    let ring = ring(&K2, &[&K1], TENANT);
    let ciphertext = ring.encrypt(&encryptor, b"secret", AAD).unwrap();
    let spent = encryptor.get_nonce_counter();

    for wrong in [0, 5, 7] {
        let mut out = vec![0xEE; wrong];
        assert!(matches!(
            ring.decrypt_into(&encryptor, &ciphertext, AAD, &mut out),
            Err(EncryptionError::DecryptionFailed(_))
        ));
        assert!(out.iter().all(|&b| b == 0xEE));
    }
    for wrong in [0, 6, 33, 35] {
        let mut out = vec![0xEE; wrong];
        assert!(matches!(
            ring.encrypt_into(&encryptor, b"secret", AAD, &mut out),
            Err(EncryptionError::EncryptionFailed(_))
        ));
        assert!(out.iter().all(|&b| b == 0xEE));
    }
    assert_eq!(encryptor.get_nonce_counter(), spent);
}

/// A failed read never leaves plaintext, or the previous contents, in the buffer.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn failed_authentication_zeroes_the_buffer() {
    let encryptor = ZeroKnowledgeEncryptor::new().unwrap();
    let ring = ring(&K2, &[&K1], TENANT);

    for len in [6usize, 65_536] {
        let good = ring.encrypt(&encryptor, &vec![0x5A; len], AAD).unwrap();
        // One flipped bit in the nonce, the body and the tag.
        for position in [0, 12, good.len() - 1] {
            let mut tampered = good.clone();
            tampered[position] ^= 1;
            let mut out = vec![0xEE; len];
            assert!(matches!(
                ring.decrypt_into(&encryptor, &tampered, AAD, &mut out),
                Err(EncryptionError::AuthenticationFailed)
            ));
            assert!(out.iter().all(|&b| b == 0), "len {len}, byte {position}");
        }
        let mut out = vec![0xEE; len];
        assert!(matches!(
            ring.decrypt_into(&encryptor, &good, b"other aad", &mut out),
            Err(EncryptionError::AuthenticationFailed)
        ));
        assert!(out.iter().all(|&b| b == 0), "len {len}, aad");
    }
}

/// Anything under the 28-byte overhead is structural, not a wrong key.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn short_ciphertext_is_structural() {
    let encryptor = ZeroKnowledgeEncryptor::new().unwrap();
    let key = PreparedKey::new(&K1).unwrap();
    for len in [0, 11, 12, 27] {
        let short = vec![0; len];
        for result in [
            encryptor.decrypt_aes_gcm(&short, &K1, AAD).map(drop),
            encryptor.decrypt_prepared(&short, &key, AAD).map(drop),
            encryptor.decrypt_into(&short, &key, AAD, &mut []),
        ] {
            assert!(
                matches!(result, Err(EncryptionError::InvalidCiphertext(_))),
                "len {len}"
            );
        }
    }
}
