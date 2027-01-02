//! A tenant key with its AES-256-GCM cipher state built once.
//!
//! Setting up AES-256-GCM expands the key into round keys and derives the GHASH
//! key. That work depends only on the key, yet the `&[u8]` calls on
//! [`ZeroKnowledgeEncryptor`](super::ZeroKnowledgeEncryptor) repeat it every time.
//! [`PreparedKey`] does it once. Each target's cipher sits behind the same three
//! functions (`cipher`, `seal`, `open`), so the code above them is shared.

use std::mem::MaybeUninit;

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::core::EncryptionError;
use super::key_derivation::key_fingerprint;

#[cfg(not(target_arch = "wasm32"))]
pub(super) use ring_backend as backend;
#[cfg(target_arch = "wasm32")]
pub(super) use rustcrypto_backend as backend;

pub(super) const NONCE_LEN: usize = 12;
pub(super) const TAG_LEN: usize = 16;

/// Bytes a ciphertext adds to its plaintext: the 12-byte nonce before it and the
/// 16-byte authentication tag after it.
///
/// Sizes the output of [`encrypt_into`](super::ZeroKnowledgeEncryptor::encrypt_into)
/// (`plaintext.len() + CIPHERTEXT_OVERHEAD`) and of
/// [`decrypt_into`](super::ZeroKnowledgeEncryptor::decrypt_into)
/// (`ciphertext.len() - CIPHERTEXT_OVERHEAD`).
pub const CIPHERTEXT_OVERHEAD: usize = NONCE_LEN + TAG_LEN;

/// Native: `ring`, hardware-accelerated.
///
/// Inlined, because a `Cipher` is over 500 bytes: returning one from a real call
/// costs the `&[u8]` methods an extra copy each time.
#[cfg(not(target_arch = "wasm32"))]
pub(super) mod ring_backend {
    use super::{EncryptionError, NONCE_LEN, TAG_LEN};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};

    pub(crate) type Cipher = LessSafeKey;

    #[inline(always)]
    pub(crate) fn cipher(key: &[u8]) -> Result<Cipher, EncryptionError> {
        // ring rejects a key only for its length.
        let key = UnboundKey::new(&AES_256_GCM, key)
            .map_err(|_| EncryptionError::InvalidKeyLength(key.len()))?;
        Ok(LessSafeKey::new(key))
    }

    /// Encrypt `in_out` in place and return its authentication tag.
    #[inline(always)]
    pub(crate) fn seal(
        cipher: &Cipher,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG_LEN], EncryptionError> {
        let tag = cipher
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                in_out,
            )
            .map_err(|e| {
                EncryptionError::EncryptionFailed(format!("AES-GCM encryption failed: {e:?}"))
            })?;
        let mut bytes = [0u8; TAG_LEN];
        bytes.copy_from_slice(tag.as_ref());
        Ok(bytes)
    }

    /// Authenticate and decrypt `in_out` in place.
    #[inline(always)]
    pub(crate) fn open(
        cipher: &Cipher,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        tag: &[u8; TAG_LEN],
        in_out: &mut [u8],
    ) -> Result<(), EncryptionError> {
        cipher
            .open_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                (*tag).into(),
                in_out,
                0..,
            )
            .map(|_| ())
            .map_err(|_| EncryptionError::AuthenticationFailed)
    }
}

/// wasm32: RustCrypto's `aes-gcm`, pure Rust, because `ring` needs a C toolchain
/// there. Native unit tests compile it too, to check its bytes against `ring`'s.
#[cfg(any(target_arch = "wasm32", test))]
pub(super) mod rustcrypto_backend {
    use super::{EncryptionError, NONCE_LEN, TAG_LEN};
    use aes_gcm::{
        aead::{AeadInPlace, KeyInit},
        Aes256Gcm, Nonce, Tag,
    };

    pub(crate) type Cipher = Aes256Gcm;

    pub(crate) fn cipher(key: &[u8]) -> Result<Cipher, EncryptionError> {
        Aes256Gcm::new_from_slice(key).map_err(|_| EncryptionError::InvalidKeyLength(key.len()))
    }

    /// Encrypt `in_out` in place and return its authentication tag.
    pub(crate) fn seal(
        cipher: &Cipher,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG_LEN], EncryptionError> {
        cipher
            .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, in_out)
            .map(Into::into)
            .map_err(|e| EncryptionError::EncryptionFailed(format!("AES-GCM encrypt failed: {e}")))
    }

    /// Authenticate and decrypt `in_out` in place.
    pub(crate) fn open(
        cipher: &Cipher,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        tag: &[u8; TAG_LEN],
        in_out: &mut [u8],
    ) -> Result<(), EncryptionError> {
        cipher
            .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, in_out, Tag::from_slice(tag))
            .map_err(|_| EncryptionError::AuthenticationFailed)
    }
}

/// A 256-bit encryption key with its AES-256-GCM cipher state already built.
///
/// Build one when the tenant key is derived, keep it as long as that key, and pass
/// it to [`encrypt_prepared`](super::ZeroKnowledgeEncryptor::encrypt_prepared),
/// [`decrypt_prepared`](super::ZeroKnowledgeEncryptor::decrypt_prepared) and their
/// `_into` forms. Ciphertext is interchangeable with the `&[u8]` calls' under the
/// same key.
///
/// # Key material
///
/// The state is as sensitive as the key: AES-256's first two round keys *are* the
/// key. It lives in one heap allocation, with the key itself, so moving a `PreparedKey` copies no key
/// material, and every byte of that allocation is overwritten with zeros on drop.
/// Building the state passes it through the stack, and those copies are not wiped;
/// the `&[u8]` calls leave the same copies on every call. There is no `Clone`, no
/// way to read the key back, and `Debug` prints no key bytes.
///
/// # Examples
///
/// ```
/// use cachekit_core::{derive_domain_key, PreparedKey, ZeroKnowledgeEncryptor};
/// use zeroize::Zeroizing;
///
/// let master_key = Zeroizing::new([0x11u8; 32]); // from your secret manager
/// let tenant_key = Zeroizing::new(derive_domain_key(
///     master_key.as_slice(),
///     "encryption",
///     b"tenant-123",
/// )?);
/// let key = PreparedKey::new(tenant_key.as_slice())?;
///
/// let encryptor = ZeroKnowledgeEncryptor::new()?;
/// let ciphertext = encryptor.encrypt_prepared(b"cached value", &key, b"aad")?;
/// assert_eq!(encryptor.decrypt_prepared(&ciphertext, &key, b"aad")?, b"cached value");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct PreparedKey(Box<WipedOnDrop<KeyState>>);

struct KeyState {
    cipher: backend::Cipher,
    /// Kept for [`PreparedKey::fingerprint`], and here so that it is wiped with the
    /// state and never copied by a move.
    key: [u8; 32],
}

impl PreparedKey {
    /// Build the cipher state for a 32-byte key. The caller still owns, and should
    /// zeroize, `key`.
    ///
    /// # Errors
    ///
    /// [`EncryptionError::InvalidKeyLength`] if `key` is not 32 bytes.
    pub fn new(key: &[u8]) -> Result<Self, EncryptionError> {
        let cipher = backend::cipher(key)?;
        let key = key
            .try_into()
            .map_err(|_| EncryptionError::InvalidKeyLength(key.len()))?;
        Ok(Self(Box::new(WipedOnDrop::new(KeyState { cipher, key }))))
    }

    pub(super) fn cipher(&self) -> &backend::Cipher {
        &self.0.get().cipher
    }

    pub(super) fn fingerprint(&self) -> [u8; 16] {
        key_fingerprint(&self.0.get().key)
    }
}

impl ZeroizeOnDrop for PreparedKey {}

impl std::fmt::Debug for PreparedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedKey(<redacted>)")
    }
}

/// Overwrites every byte of `T` when dropped.
///
/// Neither backend wipes its whole state: `ring`'s has no `Zeroize`, and `aes-gcm`
/// wipes the AES round keys but not the GHASH key. `T` must keep its state inline,
/// because memory it points to is not wiped.
///
/// The field is `MaybeUninit` so that all-zero bytes are a valid value for it after
/// the wipe; they are not one for `T`. It is always initialized until `drop`.
struct WipedOnDrop<T>(MaybeUninit<T>);

impl<T> WipedOnDrop<T> {
    fn new(value: T) -> Self {
        Self(MaybeUninit::new(value))
    }

    fn get(&self) -> &T {
        // SAFETY: `new` initializes the field and only `drop` ends that.
        unsafe { self.0.assume_init_ref() }
    }
}

impl<T> Drop for WipedOnDrop<T> {
    fn drop(&mut self) {
        // SAFETY: initialized since `new`, and nothing reads it as `T` again.
        unsafe { self.0.assume_init_drop() };
        // As a slice, because that impl writes byte by byte. The one for a lone
        // `MaybeUninit` is a typed write, which need not reach padding.
        std::slice::from_mut(&mut self.0).zeroize();
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::mem::{needs_drop, size_of, ManuallyDrop};

    const KEY: [u8; 32] = [0x42; 32];
    const NONCE: [u8; NONCE_LEN] = [0xA5; NONCE_LEN];
    const AAD: &[u8] = b"cachekit:v3:tenant:ns";

    /// Drop `value` in place and return the bytes it leaves behind.
    fn bytes_after_drop<T>(value: T) -> Vec<u8> {
        let mut slot = ManuallyDrop::new(WipedOnDrop::new(value));
        let slot = &raw mut slot;
        // SAFETY: `slot` is live and initialized, and dropped only here.
        unsafe { ManuallyDrop::drop(&mut *slot) };
        (0..size_of::<T>())
            // SAFETY: in bounds of `slot`, and the drop initialized every byte.
            .map(|i| unsafe { slot.cast::<u8>().add(i).read() })
            .collect()
    }

    #[test]
    fn drop_overwrites_every_byte() {
        assert_eq!(bytes_after_drop([0xAAu8; 64]), [0; 64]);
        // Padding included: 7 of these 16 bytes belong to no field.
        assert_eq!(bytes_after_drop((0xAAu8, u64::MAX)), [0; 16]);
    }

    #[test]
    fn drop_wipes_both_cipher_states() {
        for left in [
            bytes_after_drop(ring_backend::cipher(&KEY).unwrap()),
            bytes_after_drop(rustcrypto_backend::cipher(&KEY).unwrap()),
        ] {
            assert!(left.iter().all(|&b| b == 0), "state survived the drop");
        }
    }

    /// `WipedOnDrop` wipes inline bytes only. A `ring` release that gives its key
    /// drop glue may have moved the schedule behind a pointer, so re-check then.
    #[test]
    fn ring_key_still_holds_its_schedule_inline() {
        assert!(!needs_drop::<ring_backend::Cipher>());
    }

    #[test]
    fn rejects_every_wrong_key_length() {
        for len in [0, 16, 31, 33, 64] {
            assert!(matches!(
                PreparedKey::new(&vec![1u8; len]),
                Err(EncryptionError::InvalidKeyLength(got)) if got == len
            ));
            assert!(matches!(
                rustcrypto_backend::cipher(&vec![1u8; len]),
                Err(EncryptionError::InvalidKeyLength(got)) if got == len
            ));
        }
    }

    #[test]
    fn debug_prints_no_key_bytes() {
        let key = PreparedKey::new(&KEY).unwrap();
        assert_eq!(format!("{key:?}"), "PreparedKey(<redacted>)");
    }

    /// SDK bindings share one key across threads.
    #[test]
    fn is_send_sync_and_zeroize_on_drop() {
        fn check<T: Send + Sync + ZeroizeOnDrop>() {}
        check::<PreparedKey>();
    }

    /// The wasm32 backend, run natively, seals and opens `ring`'s exact bytes.
    #[test]
    fn backends_agree_byte_for_byte() {
        let ring = ring_backend::cipher(&KEY).unwrap();
        let rustcrypto = rustcrypto_backend::cipher(&KEY).unwrap();
        for len in [0usize, 1, 15, 16, 17, 1024, 65536] {
            let plaintext: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();

            let mut a = plaintext.clone();
            let mut b = plaintext.clone();
            let tag = ring_backend::seal(&ring, &NONCE, AAD, &mut a).unwrap();
            let tag_b = rustcrypto_backend::seal(&rustcrypto, &NONCE, AAD, &mut b).unwrap();
            assert_eq!((&a, tag), (&b, tag_b), "seal, len {len}");

            ring_backend::open(&ring, &NONCE, AAD, &tag, &mut b).unwrap();
            rustcrypto_backend::open(&rustcrypto, &NONCE, AAD, &tag, &mut a).unwrap();
            assert_eq!((&a, &b), (&plaintext, &plaintext), "open, len {len}");

            let mut bad_tag = tag;
            bad_tag[0] ^= 1;
            assert!(matches!(
                rustcrypto_backend::open(&rustcrypto, &NONCE, AAD, &bad_tag, &mut a),
                Err(EncryptionError::AuthenticationFailed)
            ));
        }
    }

    /// Sealing each protocol vector under its own nonce reproduces its ciphertext
    /// exactly, on both backends. `tests/prepared_key.rs` opens the same vectors
    /// and pins the fixture's sha256.
    #[test]
    fn seals_the_protocol_vectors_exactly() {
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/encryption.json")).unwrap();
        let hex = |value: &serde_json::Value| hex::decode(value.as_str().unwrap()).unwrap();
        let master = hex(&doc["master_key_hex"]);
        let ring = &doc["keyring"];
        let master_of = |row: &serde_json::Value| {
            let entries = ring["entries"].as_array().unwrap();
            let entry = entries.iter().find(|e| e["id"] == row["encrypted_with"]);
            entry.map_or_else(|| master.clone(), |e| hex(&e["master_key_hex"]))
        };

        let mut sealed = 0;
        for section in [&doc, &doc["default_tenant"], ring] {
            let tenant = section["tenant_id"].as_str().unwrap();
            for row in section["vectors"].as_array().unwrap() {
                let key =
                    crate::derive_domain_key(&master_of(row), "encryption", tenant.as_bytes())
                        .unwrap();
                let expected = hex(&row["ciphertext_hex"]);
                let nonce: [u8; NONCE_LEN] = expected[..NONCE_LEN].try_into().unwrap();
                let (plaintext, aad) = (hex(&row["plaintext_hex"]), hex(&row["aad_hex"]));

                let prepared = PreparedKey::new(&key).unwrap();
                let mut body = plaintext.clone();
                let tag = ring_backend::seal(prepared.cipher(), &nonce, &aad, &mut body).unwrap();
                assert_eq!(
                    [&nonce[..], &body, &tag].concat(),
                    expected,
                    "{}",
                    row["name"]
                );

                let rustcrypto = rustcrypto_backend::cipher(&key).unwrap();
                let mut body = plaintext;
                let tag = rustcrypto_backend::seal(&rustcrypto, &nonce, &aad, &mut body).unwrap();
                assert_eq!(
                    [&nonce[..], &body, &tag].concat(),
                    expected,
                    "{}",
                    row["name"]
                );
                sealed += 1;
            }
        }
        assert!(sealed >= 12, "only {sealed} vectors sealed");
    }
}
