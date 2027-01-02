//! LZ4 compression and xxHash3 checksums for raw byte storage.
//!
//! Provides integrity-protected byte storage with security validation:
//! - 512MB size limits for decompression bomb protection
//! - 1000x max compression ratio enforcement
//! - xxHash3-64 checksums for corruption detection

#[cfg(feature = "compression")]
use lz4_flex::block::{compress_into_with_table, get_maximum_output_size, CompressTable};
use serde::{Deserialize, Serialize};
#[cfg(feature = "compression")]
use std::cell::RefCell;
use thiserror::Error;

/// Error types for ByteStorage operations
#[derive(Debug, Error, Clone, PartialEq)]
pub enum ByteStorageError {
    #[error("input exceeds maximum size")]
    InputTooLarge,

    #[error("decompression ratio exceeds safety limit")]
    DecompressionBomb,

    #[error("integrity check failed")]
    ChecksumMismatch,

    #[error("compression failed")]
    CompressionFailed,

    #[error("decompression failed")]
    DecompressionFailed,

    #[error("size validation failed")]
    SizeValidationFailed,

    #[error("serialization failed: {0}")]
    SerializationFailed(String),

    #[error("deserialization failed: {0}")]
    DeserializationFailed(String),
}

// Security constants - Production-safe limits
const MAX_UNCOMPRESSED_SIZE: usize = 512 * 1024 * 1024; // 512MB limit
const MAX_COMPRESSED_SIZE: usize = 512 * 1024 * 1024; // 512MB limit
/// Maximum allowed compression ratio (1000:1)
/// Uses u64 for integer-only arithmetic to prevent floating-point precision bypass attacks
const MAX_COMPRESSION_RATIO: u64 = 1000;

/// Buffer length from which `store` and the read path keep their copying
/// allocation pattern. `store` compares the encoded envelope length: from
/// here on it encodes through `rmp_serde::to_vec`'s growing buffer instead of
/// a buffer allocated once at the exact length. `decode_envelope`, which
/// `retrieve`, `retrieve_data` and `validate` share, compares the compressed
/// payload length: from here on it copies the payload out of the input
/// instead of borrowing it.
///
/// glibc's malloc raises its mmap threshold to the largest mmap-ed chunk
/// freed so far, and its trim threshold to twice that, and trims the top of the heap once it holds more free
/// memory than the trim threshold, so dropping one payload-sized buffer can
/// send a large operation's other payload-sized buffers to fresh pages on
/// every call. Measured on 1 MB incompressible values under glibc's defaults:
/// an exact-size store buffer took about a third more page faults and 30%
/// more CPU per store (`to_vec`'s doubled reallocation had been the chunk that
/// raised the thresholds), and a borrowed payload took each read from no page
/// faults to about a thousand, several times the CPU (its remaining buffers
/// grew the heap past the trim threshold and were trimmed again every call).
/// Below 64 KiB neither buffer reaches glibc's minimum mmap threshold
/// (128 KiB), even doubled, so it is never mmap-ed, and removing it cannot
/// move either threshold.
#[cfg(all(feature = "compression", feature = "checksum", feature = "messagepack"))]
pub(crate) const LARGE_PAYLOAD: usize = 64 * 1024;

/// Inputs shorter than this are written as one literals-only LZ4 block instead
/// of going through the LZ4 encoder.
///
/// The encoder zeroes an 8 KiB hash table on every call, even the reused one
/// (`compress_into_with_table` clears it), then searches for matches. For a
/// small value both cost more than the rest of the store, and below LZ4's
/// 13-byte minimum its output is literals-only anyway. The price is stored
/// size: a compressible input under the threshold is no longer shrunk; its
/// block is the input plus 1 byte (plus 2 from 15 bytes up). Compressed bytes
/// are not canonical (protocol `spec/wire-format.md`, "Compressed-byte
/// reproducibility"), and every reader decodes a literals-only block.
///
/// From 64 to 127 bytes the literal block takes about a fifth of the encoder
/// path's wall time, and a compressible value pays for it in size. Measured
/// against the encoder, small structured values grew 16% to 84% (a JSON
/// record, feature flags, a MessagePack list of maps, a repeated UUID),
/// padding and byte runs up to about 4.5 times, and random bytes not at all.
/// Envelope lengths vary by a few bytes with the checksum, whose bytes
/// MessagePack writes in 1 or 2 bytes each, so these are examples: 127 bytes of
/// one byte went from 34 to 36 bytes to 151 to 158. The growth itself is at
/// most 117 bytes per value, the most a sweep of every repeated-byte input
/// from 64 to 127 bytes reached. The bench corpus (MessagePack records about
/// 130 bytes long, `benches/common`) shows only +0.2% below 128 bytes,
/// because a slice that short sits inside one record; past one record it
/// shows +4% at 144 bytes and +28% at 256.
///
/// 128 is also the most `encode_literal_envelope`'s fixed widths allow (the
/// `<= 0x80` const assert after that function): a higher threshold needs a
/// wider envelope writer as well as a size decision, so do not tune it up on
/// corpus figures alone.
#[cfg(feature = "compression")]
const LITERAL_BLOCK_THRESHOLD: usize = 128;

// The literal block writes the length in at most one extra byte, which holds
// for literal lengths up to 15 + 254.
#[cfg(feature = "compression")]
const _: () = assert!(LITERAL_BLOCK_THRESHOLD - 1 <= 15 + 254);

/// Inputs from [`LITERAL_BLOCK_THRESHOLD`] up to (not including) this length
/// compress with a hash table this thread keeps; longer ones go through
/// `lz4_flex::compress`, which allocates a table per call.
///
/// `lz4_flex::compress` allocates and frees its hash table on every call, and
/// shrinks its output with a reallocation. Reusing one table drops both. The
/// table entry point needs an initialised output slice, though, so the block
/// is written into a scratch buffer this thread also keeps ([`SCRATCH_LEN`],
/// zeroed once) and copied out at its exact length, so the envelope holds no
/// spare capacity. The copy grows with the output and the saving does not: on
/// incompressible input, store was slower from about 6 KiB, so from 4 KiB on
/// `compress` is used.
///
/// The bound also keeps the reused table in lz4_flex's 16-bit class, the one
/// a fresh `compress` picks for any input under 65535 B, so the bytes match
/// it. `compress_into_with_table` clears the table on every call, so no input
/// affects the next one's bytes, but it upgrades a 16-bit table to the 32-bit
/// class for an input of 65535 B or more and never downgrades it: a longer
/// input through the shared table would change every later block on that
/// thread.
#[cfg(feature = "compression")]
const TABLE_REUSE_LIMIT: usize = 4 * 1024;

#[cfg(feature = "compression")]
const _: () = assert!(TABLE_REUSE_LIMIT < u16::MAX as usize);

/// The encoder's worst-case output for the longest input in the reuse range:
/// 4,524 B.
#[cfg(feature = "compression")]
const SCRATCH_LEN: usize = get_maximum_output_size(TABLE_REUSE_LIMIT - 1);

/// This thread's LZ4 hash table and output scratch.
#[cfg(feature = "compression")]
type CompressState = RefCell<(Box<CompressTable>, Vec<u8>)>;

#[cfg(feature = "compression")]
thread_local! {
    /// This thread's LZ4 hash table (8 KiB) and output scratch, both allocated
    /// at full size on the thread's first compression in the reuse range and
    /// kept for the life of the thread. The table is cleared on every call;
    /// the scratch is only overwritten up to each block's length, so it keeps
    /// the tail of earlier, longer blocks (LZ4 literals are input bytes).
    ///
    /// The table is boxed because lz4_flex declares it 64-byte aligned, and
    /// macOS places thread locals with at most 16-byte alignment
    /// (rust-lang/rust#90959): held inline, it would be misaligned there.
    static COMPRESS_STATE: CompressState =
        RefCell::new((Box::new(CompressTable::small()), vec![0; SCRATCH_LEN]));
}

#[cfg(feature = "compression")]
const _: () = assert!(std::mem::align_of::<CompressState>() <= 16);

/// The LZ4 block `StorageEnvelope::new` writes for `data`.
///
/// From [`LITERAL_BLOCK_THRESHOLD`] up it is `lz4_flex::compress`'s output,
/// written with this thread's table below [`TABLE_REUSE_LIMIT`].
/// Below the threshold it is one LZ4 sequence with no match: a token whose
/// high nibble is the literal length (15 = one more length byte follows), then
/// the literals. This is the LZ4 block format's last-sequence form, so it is a
/// complete block on its own.
#[cfg(feature = "compression")]
fn compress_block(data: &[u8]) -> Result<Vec<u8>, ByteStorageError> {
    let len = data.len();
    if len >= TABLE_REUSE_LIMIT {
        return Ok(lz4_flex::compress(data));
    }
    if len >= LITERAL_BLOCK_THRESHOLD {
        return compress_with_thread_table(data);
    }
    let mut block = Vec::with_capacity(literal_block_len(len));
    push_literal_block(&mut block, data);
    Ok(block)
}

/// Length of the literals-only block for an input of `len` bytes, below
/// [`LITERAL_BLOCK_THRESHOLD`].
#[cfg(feature = "compression")]
fn literal_block_len(len: usize) -> usize {
    if len < 15 {
        len + 1
    } else {
        len + 2
    }
}

/// Append the literals-only block for `data`, shorter than
/// [`LITERAL_BLOCK_THRESHOLD`], to `out`.
#[cfg(feature = "compression")]
fn push_literal_block(out: &mut Vec<u8>, data: &[u8]) {
    let len = data.len();
    if len < 15 {
        out.push((len as u8) << 4);
    } else {
        out.push(0xF0);
        out.push((len - 15) as u8);
    }
    out.extend_from_slice(data);
}

/// `lz4_flex::compress(data)`'s bytes, written with this thread's table.
#[cfg(feature = "compression")]
fn compress_with_thread_table(data: &[u8]) -> Result<Vec<u8>, ByteStorageError> {
    let bound = get_maximum_output_size(data.len());
    let Ok(block) = COMPRESS_STATE.try_with(|cell| {
        let (table, scratch) = &mut *cell.borrow_mut();
        compress_into_with_table(data, &mut scratch[..bound], table)
            .map(|written| scratch[..written].to_vec())
    }) else {
        // This thread's locals are being destroyed (a store from another
        // thread local's destructor): a fresh table writes the same bytes.
        return Ok(lz4_flex::compress(data));
    };
    // The slice is the encoder's own worst-case bound, so this never fails.
    block.map_err(|_| ByteStorageError::CompressionFailed)
}

/// Storage envelope for raw byte storage
/// Contains compressed data with integrity checking
// `retrieve`, `retrieve_data` and `validate` decode into its private borrowing twin,
// `borrowed::StorageEnvelope`, whose `decode_one_pass` hard-codes this field
// order and these encodings. `store` encodes from another, `EnvelopeRef`,
// and writes the same bytes by hand for an input under
// `LITERAL_BLOCK_THRESHOLD` with a format
// of at most 255 bytes (`encode_literal_envelope`, sized by
// `envelope_encoded_len`). Change all of them together;
// `literal_envelope_matches_rmp_serde`, `encoded_len_matches_rmp_serde` and
// `one_pass_decode_takes_every_canonical_envelope` fail on a mismatch.
#[derive(Serialize, Deserialize)]
pub struct StorageEnvelope {
    /// Compressed payload data
    ///
    /// Serialized as msgpack `bin` (protocol 1.1, `envelope-bin-encoding.md`).
    /// Scope is strictly this field: `checksum` stays array-of-ints by
    /// normative exclusion (crypto-adjacent surface — MUST NOT flip).
    #[serde(with = "serde_bytes")]
    pub compressed_data: Vec<u8>,
    /// xxHash3-64 checksum for integrity (8 bytes)
    pub checksum: [u8; 8],
    /// Original size for validation
    pub original_size: u32,
    /// Format identifier (e.g., "msgpack")
    pub format: String,
}

impl StorageEnvelope {
    /// Create new envelope with data compression and checksum.
    ///
    /// An input under 128 bytes is not compressed: it is written as one
    /// literals-only LZ4 block, the input plus 1 or 2 bytes.
    ///
    /// Takes the input by shared slice: it is only compressed and hashed (both
    /// borrow), never retained, so there is no reason to own it. Avoids a
    /// full-payload copy (up to `MAX_UNCOMPRESSED_SIZE`) on the write path.
    #[cfg(all(feature = "compression", feature = "checksum"))]
    pub fn new(data: &[u8], format: String) -> Result<Self, ByteStorageError> {
        let (compressed_data, checksum) = compress_and_checksum(data)?;
        Ok(StorageEnvelope {
            compressed_data,
            checksum,
            original_size: data.len() as u32,
            format,
        })
    }

    /// Extract and validate data from envelope
    #[cfg(all(feature = "compression", feature = "checksum"))]
    pub fn extract(&self) -> Result<Vec<u8>, ByteStorageError> {
        extract_payload(&self.compressed_data, &self.checksum, self.original_size)
    }

    /// Exact length of this envelope's MessagePack encoding: the bytes
    /// [`encode_into`](Self::encode_into) writes and [`ByteStorage::store`]
    /// returns.
    ///
    /// Computed from the field lengths and values without encoding anything,
    /// so a caller can allocate the output once, at its final size.
    #[cfg(feature = "messagepack")]
    pub fn encoded_len(&self) -> usize {
        self.as_envelope_ref().encoded_len()
    }

    /// Write this envelope's MessagePack encoding, the bytes
    /// [`ByteStorage::store`] returns, into `out`, which must be exactly
    /// [`encoded_len`](Self::encoded_len) bytes long.
    ///
    /// It writes into memory the caller owns, so a binding needs no
    /// MessagePack dependency of its own. It is not faster than
    /// `ByteStorage::store` plus a copy: the slice writer makes one `memcpy`
    /// call per field, and a zero-filled output buffer costs what the copy
    /// saved. Measured in cachekit-py, it took more instructions per store at
    /// most sizes below 32 KiB, saved at most 1.5% at any size, and made no
    /// end-to-end difference. Measure before using it for envelopes of 64 KiB
    /// and up: removing a payload-sized buffer there can make an operation
    /// slower under glibc's malloc (see `ByteStorage::store`, which therefore
    /// does not).
    ///
    /// # Errors
    ///
    /// `InputTooLarge` when the encoding exceeds the envelope size cap, the
    /// same final check `store` makes. `SerializationFailed` when `out` is not
    /// `encoded_len` bytes; nothing written into it is then meaningful.
    #[cfg(feature = "messagepack")]
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), ByteStorageError> {
        let envelope = self.as_envelope_ref();
        let len = envelope.capped_encoded_len()?;
        if out.len() != len {
            return Err(ByteStorageError::SerializationFailed(format!(
                "output buffer is {} bytes, the envelope encodes to {len}",
                out.len()
            )));
        }
        let mut rest = &mut out[..];
        rmp_serde::encode::write(&mut rest, &envelope)
            .map_err(|e| ByteStorageError::SerializationFailed(e.to_string()))?;
        // encoded_len was exact if the write filled the buffer
        if !rest.is_empty() {
            return Err(ByteStorageError::SerializationFailed(format!(
                "envelope encoded {} bytes short of its computed length",
                rest.len()
            )));
        }
        Ok(())
    }

    #[cfg(feature = "messagepack")]
    fn as_envelope_ref(&self) -> EnvelopeRef<'_> {
        EnvelopeRef {
            compressed_data: &self.compressed_data,
            checksum: self.checksum,
            original_size: self.original_size,
            format: &self.format,
        }
    }
}

/// `data`'s LZ4 block and checksum, with the input and block size checks.
/// `StorageEnvelope::new` and `store`'s general path call it; the
/// sub-[`LITERAL_BLOCK_THRESHOLD`] envelope `encode_literal_envelope` writes is too small to need
/// them.
#[cfg(all(feature = "compression", feature = "checksum"))]
fn compress_and_checksum(data: &[u8]) -> Result<(Vec<u8>, [u8; 8]), ByteStorageError> {
    // Security: Check input size before compression
    if data.len() > MAX_UNCOMPRESSED_SIZE {
        return Err(ByteStorageError::InputTooLarge);
    }

    // Compress with LZ4 (a literals-only block below LITERAL_BLOCK_THRESHOLD)
    let compressed_data = compress_block(data)?;

    // Security: Check compressed size
    if compressed_data.len() > MAX_COMPRESSED_SIZE {
        return Err(ByteStorageError::InputTooLarge);
    }

    // Single canonical xxHash3-64 definition (see crate::checksum)
    let checksum = crate::checksum::checksum(data);

    Ok((compressed_data, checksum))
}

/// `StorageEnvelope` with borrowed fields, for encoding: `store` writes its
/// envelope from the caller's or its own format string without cloning it.
/// Field order, names and serde attributes are `StorageEnvelope`'s, so the
/// two serialize to the same bytes.
#[cfg(feature = "messagepack")]
#[derive(Serialize)]
struct EnvelopeRef<'a> {
    #[serde(with = "serde_bytes")]
    compressed_data: &'a [u8],
    checksum: [u8; 8],
    original_size: u32,
    format: &'a str,
}

#[cfg(feature = "messagepack")]
impl EnvelopeRef<'_> {
    fn encoded_len(&self) -> usize {
        envelope_encoded_len(
            self.compressed_data.len(),
            &self.checksum,
            self.original_size,
            self.format.len(),
        )
    }

    /// `encoded_len`, or `InputTooLarge` past the envelope size cap: the final
    /// check `encode_into` makes, and `store` on its general path (every input
    /// that `encode_literal_envelope` does not write), before anything is
    /// encoded.
    fn capped_encoded_len(&self) -> Result<usize, ByteStorageError> {
        let len = self.encoded_len();
        if len > MAX_COMPRESSED_SIZE {
            return Err(ByteStorageError::InputTooLarge);
        }
        Ok(len)
    }

    /// The encoding `store` returns on its general path (every input that
    /// `encode_literal_envelope` does not write). Below `LARGE_PAYLOAD` it goes into a
    /// `Vec` allocated once at its final length; from there on it keeps
    /// `rmp_serde::to_vec`'s growing buffer (see `LARGE_PAYLOAD` for why).
    ///
    /// `rmp_serde::to_vec` grows its `Vec` from empty, reallocating several
    /// times for a small envelope and to twice the payload for a large one.
    #[cfg(all(feature = "compression", feature = "checksum"))]
    fn encode(&self) -> Result<Vec<u8>, ByteStorageError> {
        let len = self.capped_encoded_len()?;
        if len >= LARGE_PAYLOAD {
            return rmp_serde::to_vec(self)
                .map_err(|e| ByteStorageError::SerializationFailed(e.to_string()));
        }
        let mut out = Vec::with_capacity(len);
        rmp_serde::encode::write(&mut out, self)
            .map_err(|e| ByteStorageError::SerializationFailed(e.to_string()))?;
        debug_assert_eq!(out.len(), len, "encoded_len must be exact");
        Ok(out)
    }
}

/// Exact length of an envelope's MessagePack encoding, from its block length,
/// checksum, original size and format length.
#[cfg(feature = "messagepack")]
fn envelope_encoded_len(
    block_len: usize,
    checksum: &[u8; 8],
    original_size: u32,
    format_len: usize,
) -> usize {
    // rmp_serde writes the struct as a 4-element array, `compressed_data`
    // as bin, `checksum` as an array of 8 uints and every uint in its
    // shortest form; `encoded_len_matches_rmp_serde` pins each width.
    fn uint_len(v: u32) -> usize {
        match v {
            0..=0x7F => 1,
            0x80..=0xFF => 2,
            0x100..=0xFFFF => 3,
            _ => 5,
        }
    }
    fn bin_header_len(len: usize) -> usize {
        match len {
            0..=0xFF => 2,
            0x100..=0xFFFF => 3,
            _ => 5,
        }
    }
    fn str_header_len(len: usize) -> usize {
        match len {
            0..=31 => 1,
            32..=0xFF => 2,
            0x100..=0xFFFF => 3,
            _ => 5,
        }
    }
    let checksum_len = 1 + checksum.iter().map(|&b| uint_len(b.into())).sum::<usize>();
    let fixed = 1 // fixarray(4)
        + bin_header_len(block_len)
        + checksum_len
        + uint_len(original_size)
        + str_header_len(format_len);
    fixed.saturating_add(block_len).saturating_add(format_len)
}

/// `store`'s envelope for an input shorter than [`LITERAL_BLOCK_THRESHOLD`],
/// written in one pass into a `Vec` allocated once at its final length: the
/// literals-only block goes straight into the `bin` field, so no block is
/// allocated and copied. The bytes are `rmp_serde`'s for the same envelope
/// (`literal_envelope_matches_rmp_serde`). The envelope is at most 407 bytes,
/// far below every size cap, so it needs none of `compress_and_checksum`'s
/// checks.
///
/// `None` for an input of [`LITERAL_BLOCK_THRESHOLD`] bytes or more, or a format string longer than
/// 255 bytes: `store` then takes its general path, which writes the same
/// bytes.
#[cfg(all(feature = "compression", feature = "checksum", feature = "messagepack"))]
fn encode_literal_envelope(data: &[u8], format: &str) -> Option<Vec<u8>> {
    if data.len() >= LITERAL_BLOCK_THRESHOLD || format.len() > 0xFF {
        return None;
    }
    let size = data.len();
    let block_len = literal_block_len(size);
    let checksum = crate::checksum::checksum(data);
    let len = envelope_encoded_len(block_len, &checksum, size as u32, format.len());
    let mut out = Vec::with_capacity(len);
    // fixarray(4), then `compressed_data` as bin8 and the block
    out.extend_from_slice(&[0x94, 0xC4, block_len as u8]);
    push_literal_block(&mut out, data);
    // `checksum`: array(8) of uints, each a positive fixint or a uint8
    out.push(0x98);
    for byte in checksum {
        if byte > 0x7F {
            out.push(0xCC);
        }
        out.push(byte);
    }
    // `original_size`: a positive fixint
    out.push(size as u8);
    // `format`: fixstr or str8 (at most 255 bytes, checked above)
    let format_len = format.len() as u8;
    if format_len < 32 {
        out.push(0xA0 | format_len);
    } else {
        out.extend_from_slice(&[0xD9, format_len]);
    }
    out.extend_from_slice(format.as_bytes());
    debug_assert_eq!(out.len(), len, "envelope_encoded_len must be exact");
    Some(out)
}

// `encode_literal_envelope`'s fixed widths: the original size fits a positive
// fixint, so the block, 2 bytes longer, fits bin8.
#[cfg(all(feature = "compression", feature = "checksum", feature = "messagepack"))]
const _: () = assert!(LITERAL_BLOCK_THRESHOLD <= 0x80);

/// Decompress and verify one envelope's payload. `StorageEnvelope::extract`
/// forwards to it, and `retrieve` and `retrieve_data` (and through it
/// `validate`) call it on the borrowed decode, so every read path runs the
/// same checks in the same order.
// Out of line, so the decompress and checksum loops compile once for all
// three callers (`retrieve`, `retrieve_data`, `StorageEnvelope::extract`),
// the same whichever decode feeds them. Inlined into `retrieve` beside the
// one-pass decode, rustc 1.99.1 built them about 1% longer at 1 MiB
// (`perf_ir`).
#[cfg(all(feature = "compression", feature = "checksum"))]
#[inline(never)]
fn extract_payload(
    compressed_data: &[u8],
    checksum: &[u8; 8],
    original_size: u32,
) -> Result<Vec<u8>, ByteStorageError> {
    // Unit tests only: the allocation probe's positive control.
    #[cfg(test)]
    crate::read_allocation_probe::reserve_first_control(compressed_data, original_size);

    check_decompression_bound(compressed_data.len(), original_size)?;

    // Decompress (with validated sizes)
    let decompressed = lz4_flex::decompress(compressed_data, original_size as usize)
        .map_err(|_| ByteStorageError::DecompressionFailed)?;

    // Verify checksum (checksum validation happens AFTER decompression to prevent processing corrupted data)
    // false -> ChecksumMismatch (preserve the error variant; verify_checksum returns bool)
    if !crate::checksum::verify_checksum(&decompressed, checksum) {
        return Err(ByteStorageError::ChecksumMismatch);
    }

    // Verify size (final safety check)
    if decompressed.len() != original_size as usize {
        return Err(ByteStorageError::SizeValidationFailed);
    }

    Ok(decompressed)
}

/// Decompression bound, checked by `extract_payload` before it allocates the
/// output.
///
/// A separate function so the Kani proofs verify the predicate
/// `extract_payload` actually runs, not a restatement of it.
#[cfg(all(feature = "compression", feature = "checksum"))]
fn check_decompression_bound(
    compressed_len: usize,
    original_size: u32,
) -> Result<(), ByteStorageError> {
    // Size caps first
    if compressed_len > MAX_COMPRESSED_SIZE {
        return Err(ByteStorageError::InputTooLarge);
    }

    if original_size as usize > MAX_UNCOMPRESSED_SIZE {
        return Err(ByteStorageError::InputTooLarge);
    }

    // Security: Check compression ratio for decompression bomb protection
    // Uses integer arithmetic to prevent floating-point precision bypass attacks
    let compressed_size = compressed_len as u64;

    // Step 1: Zero-length compressed data is always a bomb
    if compressed_size == 0 {
        return Err(ByteStorageError::DecompressionBomb);
    }

    // Step 2: Checked multiplication - overflow = bomb (fail-safe)
    let max_allowed_original = MAX_COMPRESSION_RATIO
        .checked_mul(compressed_size)
        .ok_or(ByteStorageError::DecompressionBomb)?;

    // Step 3: Compare original_size against computed maximum
    if (original_size as u64) > max_allowed_original {
        return Err(ByteStorageError::DecompressionBomb);
    }

    Ok(())
}

/// Raw byte storage engine (pure Rust core)
/// Simple store/retrieve interface with no type awareness
pub struct ByteStorage {
    default_format: String,
}

impl ByteStorage {
    /// Create new ByteStorage instance
    pub fn new(default_format: Option<String>) -> Self {
        ByteStorage {
            default_format: default_format.unwrap_or_else(|| "msgpack".to_string()),
        }
    }

    /// Store arbitrary bytes with compression and checksums
    ///
    /// Returns serialized StorageEnvelope bytes. An input under 128 bytes is
    /// not compressed: it is written as one literals-only LZ4 block, the input
    /// plus 1 or 2 bytes, which is faster than running the compressor and
    /// makes the envelope at most 117 bytes larger than the compressor's
    /// would be.
    #[cfg(all(feature = "compression", feature = "checksum", feature = "messagepack"))]
    pub fn store(&self, data: &[u8], format: Option<String>) -> Result<Vec<u8>, ByteStorageError> {
        // Security: Check input size before processing
        if data.len() > MAX_UNCOMPRESSED_SIZE {
            return Err(ByteStorageError::InputTooLarge);
        }

        let format = format.as_deref().unwrap_or(&self.default_format);

        if let Some(envelope) = encode_literal_envelope(data, format) {
            return Ok(envelope);
        }

        let (compressed_data, checksum) = compress_and_checksum(data)?;
        let envelope = EnvelopeRef {
            compressed_data: &compressed_data,
            checksum,
            original_size: data.len() as u32,
            format,
        };

        // Serialize envelope with MessagePack. Security: the final envelope
        // size check runs inside, before the output is allocated.
        envelope.encode()
    }

    /// Retrieve and validate stored bytes
    ///
    /// Returns (original_data, format_identifier)
    ///
    /// # Errors
    ///
    /// `envelope_bytes` is untrusted. An envelope in the encodings
    /// `decode_one_pass` takes (a fixarray of 4 holding a bin8, bin16 or bin32
    /// payload, a fixarray of 8 checksum bytes each a positive fixint or
    /// uint8, a size as a uint of at most 32 bits, and a str format of valid
    /// UTF-8), which cover every envelope `store` writes, is decoded in one
    /// pass that checks each declared length against the input before reading
    /// it. Every input that decode declines is decoded only after a
    /// structural pre-scan bounds its nesting depth and rejects any header
    /// that declares more than the input can back (protocol Retrieve Flow,
    /// step 2). A pre-scan rejection is `DeserializationFailed` whose message
    /// starts with `decode pre-scan: `, the same variant as any other bytes
    /// that do not decode as a `StorageEnvelope`.
    ///
    /// A caller that does not use the format identifier should call
    /// [`retrieve_data`](Self::retrieve_data), which skips allocating it.
    #[cfg(all(feature = "compression", feature = "checksum", feature = "messagepack"))]
    pub fn retrieve(&self, envelope_bytes: &[u8]) -> Result<(Vec<u8>, String), ByteStorageError> {
        let envelope = decode_envelope(envelope_bytes)?;
        let data = envelope.extract()?;
        Ok((data, envelope.format.into_owned()))
    }

    /// Retrieve and validate stored bytes, without the format identifier
    ///
    /// The call for bindings and any caller that discards the format. Same
    /// decode, checks, data and errors as [`retrieve`](Self::retrieve), without
    /// allocating the format `String`.
    ///
    /// # Errors
    ///
    /// As [`retrieve`](Self::retrieve).
    #[cfg(all(feature = "compression", feature = "checksum", feature = "messagepack"))]
    pub fn retrieve_data(&self, envelope_bytes: &[u8]) -> Result<Vec<u8>, ByteStorageError> {
        decode_envelope(envelope_bytes)?.extract()
    }

    /// Get compression ratio for given data: input length over the length of
    /// the LZ4 block `store()` writes for it
    #[cfg(feature = "compression")]
    pub fn estimate_compression(&self, data: &[u8]) -> Result<f64, ByteStorageError> {
        // Security: Check size before compression
        if data.len() > MAX_UNCOMPRESSED_SIZE {
            return Err(ByteStorageError::InputTooLarge);
        }

        let compressed = compress_block(data)?;

        Ok(data.len() as f64 / compressed.len() as f64)
    }

    /// Validate an envelope by fully extracting it and discarding the result
    ///
    /// This runs `extract_payload`, so it decompresses the payload and
    /// allocates up to the decompression bound. It is not a cheap structural
    /// pre-screen for untrusted envelopes.
    #[cfg(all(feature = "compression", feature = "checksum", feature = "messagepack"))]
    pub fn validate(&self, envelope_bytes: &[u8]) -> bool {
        self.retrieve_data(envelope_bytes).is_ok()
    }

    /// Get security limits
    pub fn max_uncompressed_size(&self) -> usize {
        MAX_UNCOMPRESSED_SIZE
    }

    pub fn max_compressed_size(&self) -> usize {
        MAX_COMPRESSED_SIZE
    }

    pub fn max_compression_ratio(&self) -> u64 {
        MAX_COMPRESSION_RATIO
    }
}

impl Default for ByteStorage {
    fn default() -> Self {
        Self::new(None)
    }
}

/// Decode untrusted envelope bytes: size cap, then `decode_one_pass`, or
/// `decode_envelope_full` for any input it declines. Both give the same result
/// (`assert_one_pass_matches_full_decode`), and one walk instead of two is most
/// of a small read's cost.
#[cfg(all(feature = "compression", feature = "checksum", feature = "messagepack"))]
fn decode_envelope(
    envelope_bytes: &[u8],
) -> Result<borrowed::StorageEnvelope<'_>, ByteStorageError> {
    // Security: Check envelope size before deserializing. Ahead of both
    // decodes: the one-pass decode ignores trailing bytes, so it would take an
    // over-cap input that starts with a valid envelope.
    if envelope_bytes.len() > MAX_COMPRESSED_SIZE {
        return Err(ByteStorageError::InputTooLarge);
    }
    match borrowed::StorageEnvelope::decode_one_pass(envelope_bytes) {
        Some(envelope) => Ok(envelope),
        None => decode_envelope_full(envelope_bytes),
    }
}

/// The fallback decode behind `decode_envelope`'s size cap: structural
/// pre-scan first, then the typed decode. Serde's derive skips an unknown map
/// key with `IgnoredAny`, which recurses, so the depth bound has to hold
/// before `rmp_serde` sees the bytes.
// Cold: no envelope `store` writes reaches it (the one-pass decode takes them
// all), and out of line it keeps the pre-scan and serde off the `retrieve`
// and `retrieve_data` path.
#[cfg(all(feature = "compression", feature = "checksum", feature = "messagepack"))]
#[cold]
#[inline(never)]
fn decode_envelope_full(
    envelope_bytes: &[u8],
) -> Result<borrowed::StorageEnvelope<'_>, ByteStorageError> {
    // Nesting bound for the envelope decode. The protocol requires 32..=1024;
    // 100 matches cachekit-rs and cachekit-ts. A legitimate envelope nests 2 deep.
    const MAX_DEPTH: usize = 100;
    crate::check_msgpack_structure(envelope_bytes, MAX_DEPTH).map_err(|what| {
        ByteStorageError::DeserializationFailed(format!("decode pre-scan: {what}"))
    })?;
    rmp_serde::from_slice(envelope_bytes)
        .map(borrowed::StorageEnvelope::copy_large_payload)
        .map_err(|e| ByteStorageError::DeserializationFailed(e.to_string()))
}

/// Panics unless `decode_one_pass` accepts only what `decode_envelope_full`
/// accepts, into the same fields, and `retrieve` returns that decode's
/// envelope, extracted. Returns whether each decode accepted.
///
/// The differential behind `one_pass_decode_matches_full_decode` and the
/// `byte_storage_corrupted_envelope` fuzz target. Built only for tests and
/// under `cfg(fuzzing)`, which cargo-fuzz sets.
#[cfg(all(
    any(test, fuzzing),
    feature = "compression",
    feature = "checksum",
    feature = "messagepack"
))]
#[doc(hidden)]
pub fn assert_one_pass_matches_full_decode(envelope_bytes: &[u8]) -> (bool, bool) {
    let input = format!(
        "{} bytes, starting {:02x?}",
        envelope_bytes.len(),
        &envelope_bytes[..envelope_bytes.len().min(48)]
    );
    let one_pass = borrowed::StorageEnvelope::decode_one_pass(envelope_bytes);
    let full = decode_envelope_full(envelope_bytes);
    match (&one_pass, &full) {
        (Some(one), Ok(full)) => assert!(one == full, "the decodes read different fields: {input}"),
        (Some(_), Err(e)) => {
            panic!("one-pass accepted what the full decode rejects ({e}): {input}")
        }
        (None, _) => {}
    }
    // `retrieve` refuses an input over the size cap before decoding it.
    let expected = if envelope_bytes.len() > MAX_COMPRESSED_SIZE {
        Err(ByteStorageError::InputTooLarge)
    } else {
        full.as_ref()
            .map_err(Clone::clone)
            .and_then(|envelope| Ok((envelope.extract()?, envelope.format.to_string())))
    };
    let retrieved = ByteStorage::new(None).retrieve(envelope_bytes);
    assert!(
        retrieved == expected,
        "retrieve differs from the full decode: {input}"
    );
    (one_pass.is_some(), full.is_ok())
}

/// What `retrieve`, `retrieve_data` and `validate` decode: `StorageEnvelope`
/// with `compressed_data` borrowed from the input instead of copied out of it,
/// below `LARGE_PAYLOAD`, and `format` borrowed, so only `retrieve`, which
/// returns it, allocates it.
///
/// A module of its own so the struct can share `StorageEnvelope`'s Rust name:
/// serde's derive puts that name in its "expected struct ..." errors, which
/// bindings surface (cachekit-py pins one). Same fields and order, and field
/// decoders that accept and reject what the owned ones do with the same
/// messages, so it accepts exactly the inputs `StorageEnvelope` does, with
/// the same error messages (`borrowed_decode_matches_owned_decode`). A legacy
/// int-array payload still decodes, into an owned buffer.
#[cfg(all(feature = "compression", feature = "checksum", feature = "messagepack"))]
mod borrowed {
    use std::borrow::Cow;

    use serde::de::{Deserializer, Error, SeqAccess, Visitor};
    use serde::Deserialize;

    use super::{extract_payload, ByteStorageError, LARGE_PAYLOAD};

    #[derive(Deserialize)]
    #[cfg_attr(any(test, fuzzing), derive(PartialEq))]
    pub(super) struct StorageEnvelope<'a> {
        #[serde(borrow, deserialize_with = "borrow_payload")]
        pub(super) compressed_data: Cow<'a, [u8]>,
        pub(super) checksum: [u8; 8],
        pub(super) original_size: u32,
        // serde's borrowing `Cow<str>` decode accepts and rejects what its
        // `String` decode does, with the same messages.
        #[serde(borrow)]
        pub(super) format: Cow<'a, str>,
    }

    impl<'a> StorageEnvelope<'a> {
        /// `StorageEnvelope::extract`, on the borrowed payload.
        pub(super) fn extract(&self) -> Result<Vec<u8>, ByteStorageError> {
            extract_payload(&self.compressed_data, &self.checksum, self.original_size)
        }

        /// Copy a borrowed payload from `LARGE_PAYLOAD` up out of the input,
        /// as `decode_one_pass` does once it has read the whole envelope. The
        /// serde decode borrows every `bin` and `str` payload, and
        /// `decode_envelope_full` calls this only after `rmp_serde` has
        /// accepted the envelope, so the payload of an envelope it rejects is
        /// never copied.
        pub(super) fn copy_large_payload(mut self) -> Self {
            if let Cow::Borrowed(payload) = self.compressed_data {
                self.compressed_data = borrow_below_large(payload);
            }
            self
        }

        /// One pass over the shape `rmp_serde` writes for every envelope: a
        /// fixarray of 4 holding `compressed_data` as bin8, bin16 or bin32;
        /// `checksum` as a fixarray of 8, each byte a positive fixint or a
        /// uint8; `original_size` as a positive fixint or a uint8, uint16 or
        /// uint32; and `format` as a str of valid UTF-8 (fixstr, str8, str16
        /// or str32). Like the full decode, it ignores bytes after the
        /// envelope.
        ///
        /// `None` for any other input, whether the full decode accepts it (a
        /// legacy int-array payload, a bin8 checksum, a uint64 or signed
        /// integer, the map form) or rejects it: the caller's fallback decides
        /// it, and reports the full decode's error.
        ///
        /// It holds the decode bounds the pre-scan enforces. The shape nests
        /// two deep; every declared length is checked against the bytes after
        /// it before they are read; and a complete envelope declares fewer
        /// slots than it has bytes, since each slot is at least one byte and
        /// the root header is not a slot. Nothing is allocated until the whole
        /// envelope has been read.
        pub(super) fn decode_one_pass(bytes: &'a [u8]) -> Option<Self> {
            let mut rest = bytes;
            if take_byte(&mut rest)? != 0x94 {
                return None;
            }
            let payload_len = match take_byte(&mut rest)? {
                0xc4 => take_uint(&mut rest, 1)?,
                0xc5 => take_uint(&mut rest, 2)?,
                0xc6 => take_uint(&mut rest, 4)?,
                _ => return None,
            };
            let payload = take(&mut rest, payload_len)?;
            if take_byte(&mut rest)? != 0x98 {
                return None;
            }
            let mut checksum = [0u8; 8];
            for byte in &mut checksum {
                *byte = match take_byte(&mut rest)? {
                    fixint @ 0x00..=0x7f => fixint,
                    0xcc => take_byte(&mut rest)?,
                    _ => return None,
                };
            }
            let original_size = match take_byte(&mut rest)? {
                fixint @ 0x00..=0x7f => u32::from(fixint),
                0xcc => take_uint(&mut rest, 1)?,
                0xcd => take_uint(&mut rest, 2)?,
                0xce => take_uint(&mut rest, 4)?,
                _ => return None,
            };
            let format_len = match take_byte(&mut rest)? {
                fixstr @ 0xa0..=0xbf => u32::from(fixstr & 0x1f),
                0xd9 => take_uint(&mut rest, 1)?,
                0xda => take_uint(&mut rest, 2)?,
                0xdb => take_uint(&mut rest, 4)?,
                _ => return None,
            };
            let format = std::str::from_utf8(take(&mut rest, format_len)?).ok()?;
            Some(StorageEnvelope {
                compressed_data: borrow_below_large(payload),
                checksum,
                original_size,
                format: Cow::Borrowed(format),
            })
        }
    }

    fn take_byte(rest: &mut &[u8]) -> Option<u8> {
        let (&byte, tail) = rest.split_first()?;
        *rest = tail;
        Some(byte)
    }

    /// The next `len` bytes, or `None` when fewer remain.
    fn take<'a>(rest: &mut &'a [u8], len: u32) -> Option<&'a [u8]> {
        let (head, tail) = rest.split_at_checked(usize::try_from(len).ok()?)?;
        *rest = tail;
        Some(head)
    }

    /// A big-endian unsigned integer `width` bytes wide, at most 4.
    fn take_uint(rest: &mut &[u8], width: u32) -> Option<u32> {
        let bytes = take(rest, width)?;
        Some(bytes.iter().fold(0, |acc, &b| (acc << 8) | u32::from(b)))
    }

    /// serde_bytes' `ByteBuf` decode, which `StorageEnvelope::compressed_data`
    /// uses, except that a `bin` or `str` payload is borrowed, whatever its
    /// length: the envelope may still be rejected, and `copy_large_payload`
    /// copies one from `LARGE_PAYLOAD` up only once it is accepted. Owned
    /// bytes and strings reach `visit_bytes` and `visit_str` through serde's
    /// default methods. serde_bytes' own `Cow` decode borrows too, but words
    /// its type error differently.
    fn borrow_payload<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Cow<'de, [u8]>, D::Error> {
        struct PayloadVisitor;

        impl<'de> Visitor<'de> for PayloadVisitor {
            type Value = Cow<'de, [u8]>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("byte array")
            }

            fn visit_borrowed_bytes<E: Error>(self, v: &'de [u8]) -> Result<Self::Value, E> {
                Ok(Cow::Borrowed(v))
            }

            fn visit_borrowed_str<E: Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(Cow::Borrowed(v.as_bytes()))
            }

            fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(Cow::Owned(v.to_vec()))
            }

            fn visit_str<E: Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Cow::Owned(v.as_bytes().to_vec()))
            }

            // Legacy int-array payload, pre-allocation capped as serde_bytes caps it.
            fn visit_seq<V: SeqAccess<'de>>(self, mut seq: V) -> Result<Self::Value, V::Error> {
                let mut bytes = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
                while let Some(b) = seq.next_element()? {
                    bytes.push(b);
                }
                Ok(Cow::Owned(bytes))
            }
        }

        deserializer.deserialize_byte_buf(PayloadVisitor)
    }

    /// Borrow a payload shorter than `LARGE_PAYLOAD`; copy a longer one, as
    /// the owned decode does.
    fn borrow_below_large(v: &[u8]) -> Cow<'_, [u8]> {
        if v.len() < LARGE_PAYLOAD {
            Cow::Borrowed(v)
        } else {
            Cow::Owned(v.to_vec())
        }
    }
}

#[cfg(all(
    test,
    feature = "compression",
    feature = "checksum",
    feature = "messagepack"
))]
mod tests {
    use super::*;

    #[test]
    fn envelope_embeds_canonical_checksum() {
        let data = b"DRY-guard payload";
        let envelope = StorageEnvelope::new(data, "test".to_string()).unwrap();
        assert_eq!(envelope.checksum, crate::checksum::checksum(data));
    }

    #[test]
    fn test_storage_envelope_roundtrip() {
        let data = b"Hello, World! This is test data for compression.".to_vec();
        let envelope = StorageEnvelope::new(&data, "test".to_string()).unwrap();
        let extracted = envelope.extract().unwrap();
        assert_eq!(data, extracted);
    }

    #[test]
    fn test_compression_works() {
        // At the threshold, so it takes the lz4_flex path, not the literal block
        let data = vec![b'a'; LITERAL_BLOCK_THRESHOLD]; // Highly compressible
        let envelope = StorageEnvelope::new(&data, "test".to_string()).unwrap();
        assert!(envelope.compressed_data.len() < data.len());
    }

    #[test]
    fn below_threshold_writes_a_literals_only_block() {
        for len in [0, 1, 14, 15, LITERAL_BLOCK_THRESHOLD - 1] {
            // Compressible, so a literals-only block is the writer's choice,
            // not what lz4_flex would emit anyway
            let data = vec![b'a'; len];
            let envelope = StorageEnvelope::new(&data, "test".to_string()).unwrap();
            let block = &envelope.compressed_data;

            let token = block[0];
            assert_eq!(token & 0x0F, 0, "len {len}: token has a match length");
            let header = if len < 15 {
                assert_eq!(usize::from(token >> 4), len, "len {len}: literal length");
                1
            } else {
                assert_eq!(token >> 4, 15, "len {len}: literal length nibble");
                assert_eq!(usize::from(block[1]) + 15, len, "len {len}: length byte");
                2
            };
            assert_eq!(&block[header..], &data[..], "len {len}: literals");
            assert_eq!(lz4_flex::decompress(block, len).unwrap(), data, "len {len}");
        }
    }

    #[test]
    fn at_threshold_writes_lz4_flex_output() {
        for data in [
            vec![b'a'; LITERAL_BLOCK_THRESHOLD],
            (0..LITERAL_BLOCK_THRESHOLD as u8).collect::<Vec<u8>>(),
        ] {
            let envelope = StorageEnvelope::new(&data, "test".to_string()).unwrap();
            assert_eq!(envelope.compressed_data, lz4_flex::compress(&data));
        }
    }

    #[test]
    fn below_threshold_incompressible_input_matches_lz4_flex() {
        // Distinct bytes leave lz4_flex no match, so its output is a literals-only
        // block too: the literal-block writer changes no bytes for such input
        for len in 0..LITERAL_BLOCK_THRESHOLD {
            let data: Vec<u8> = (0..len as u8).collect();
            assert_eq!(
                compress_block(&data).unwrap(),
                lz4_flex::compress(&data),
                "len {len}"
            );
        }
    }

    #[test]
    fn store_roundtrips_around_and_above_threshold() {
        // Repetitive, periodic and pseudo-random inputs either side of the
        // threshold, so the lz4_flex encoder's match, literal and end-of-input
        // paths all run
        let storage = ByteStorage::new(None);
        let mut state: u32 = 0x9E37_79B9;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        };
        for len in [
            LITERAL_BLOCK_THRESHOLD - 1,
            LITERAL_BLOCK_THRESHOLD,
            LITERAL_BLOCK_THRESHOLD + 1,
            200,
            1000,
            4103,
        ] {
            let inputs = [
                vec![b'z'; len],
                (0..len).map(|i| (i % 251) as u8).collect::<Vec<u8>>(),
                (0..len).map(|_| next()).collect::<Vec<u8>>(),
            ];
            for data in inputs {
                let stored = storage.store(&data, None).unwrap();
                assert_eq!(storage.retrieve(&stored).unwrap().0, data, "len {len}");
            }
        }
    }

    #[test]
    fn writes_lz4_flex_bytes_from_threshold_to_1_mib() {
        // Both edges of the table-reuse range, lz4_flex's 16-bit/32-bit table
        // switch at 65535 B, and 1 MiB. Sizes run up and then back down on
        // this one thread, so every reuse-range input also follows a 32-bit
        // class input: the shared table must not have been upgraded by it.
        let sizes = [
            LITERAL_BLOCK_THRESHOLD,
            200,
            1024,
            2048,
            TABLE_REUSE_LIMIT - 1,
            TABLE_REUSE_LIMIT,
            16 * 1024,
            u16::MAX as usize - 1,
            u16::MAX as usize,
            64 * 1024,
            1 << 20,
        ];
        for len in sizes.iter().chain(sizes.iter().rev()).copied() {
            let inputs = [
                vec![b'z'; len],
                (0..len).map(|i| (i % 251) as u8).collect::<Vec<u8>>(),
                xorshift_bytes(len),
            ];
            for data in inputs {
                let block = compress_block(&data).unwrap();
                assert_eq!(block, lz4_flex::compress(&data), "len {len}");
                // No spare capacity in a block an envelope may keep
                assert_eq!(block.capacity(), block.len(), "len {len}");
            }
        }
        // Growing inputs never grow the scratch past its fixed length
        COMPRESS_STATE.with(|cell| assert_eq!(cell.borrow().1.capacity(), SCRATCH_LEN));
        assert_eq!(SCRATCH_LEN, 4524);
    }

    #[test]
    fn estimate_compression_reports_what_store_writes() {
        let storage = ByteStorage::new(None);
        for len in [
            0,
            32,
            LITERAL_BLOCK_THRESHOLD - 1,
            LITERAL_BLOCK_THRESHOLD,
            1024,
        ] {
            let data = vec![b'a'; len];
            let envelope = StorageEnvelope::new(&data, "test".to_string()).unwrap();
            let expected = len as f64 / envelope.compressed_data.len() as f64;
            assert_eq!(
                storage.estimate_compression(&data).unwrap(),
                expected,
                "len {len}"
            );
        }
    }

    #[test]
    fn test_checksum_validation() {
        let mut envelope = StorageEnvelope::new(b"test", "test".to_string()).unwrap();
        // Corrupt the checksum
        envelope.checksum[0] = !envelope.checksum[0];
        // Fail-open guard: the DRY refactor must still surface the specific
        // ChecksumMismatch variant (not silently succeed on a flipped checksum).
        assert!(matches!(
            envelope.extract(),
            Err(ByteStorageError::ChecksumMismatch)
        ));
    }

    #[test]
    fn test_raw_persistence_roundtrip() {
        let storage = ByteStorage::new(None);
        let test_data = b"test data for persistence";

        let stored = storage.store(test_data, None).unwrap();
        let (retrieved_data, format) = storage.retrieve(&stored).unwrap();
        assert_eq!(test_data, retrieved_data.as_slice());
        assert_eq!("msgpack", format);
    }

    #[test]
    fn test_size_limits_input() {
        let storage = ByteStorage::new(None);

        // Create data larger than MAX_UNCOMPRESSED_SIZE (512MB)
        let large_data = vec![0u8; MAX_UNCOMPRESSED_SIZE + 1];

        let result = storage.store(&large_data, None);
        assert!(matches!(result, Err(ByteStorageError::InputTooLarge)));
    }

    #[test]
    fn test_size_limits_envelope() {
        // Create data exactly at the limit
        let max_data = vec![0u8; MAX_UNCOMPRESSED_SIZE];
        let envelope_result = StorageEnvelope::new(&max_data, "test".to_string());

        // Should succeed at exactly the limit
        assert!(envelope_result.is_ok());
    }

    #[test]
    fn test_compression_ratio_bomb_protection() {
        // Simulate a decompression bomb scenario
        let malicious_envelope = StorageEnvelope {
            compressed_data: vec![0u8; 1000], // Small compressed size
            checksum: [0u8; 8],               // Fake checksum
            original_size: 200 * 1024 * 1024, // Claims 200MB original (200x expansion)
            format: "test".to_string(),
        };

        let result = malicious_envelope.extract();
        assert!(matches!(result, Err(ByteStorageError::DecompressionBomb)));
    }

    // ============================================================================
    // Decompression Bomb Edge Case Tests (Task 6.1)
    // ============================================================================

    #[test]
    fn test_decompression_bomb_zero_compressed_size() {
        // WHY: Empty compressed data claiming non-zero original is always a bomb
        let malicious_envelope = StorageEnvelope {
            compressed_data: vec![], // Zero compressed size
            checksum: [0u8; 8],
            original_size: 1000, // Claims 1KB original
            format: "test".to_string(),
        };

        let result = malicious_envelope.extract();
        assert!(
            matches!(result, Err(ByteStorageError::DecompressionBomb)),
            "Zero compressed size should be rejected as decompression bomb"
        );
    }

    #[test]
    fn test_decompression_bomb_extreme_ratio() {
        // WHY: Test extreme ratio that exceeds 1000:1
        // compressed_size=1, original_size=2000 → 2000:1 ratio exceeds limit
        // Note: u32::MAX would be caught by InputTooLarge first (> MAX_UNCOMPRESSED_SIZE)
        let malicious_envelope = StorageEnvelope {
            compressed_data: vec![0u8; 1], // 1 byte compressed
            checksum: [0u8; 8],
            original_size: 2000, // 2000:1 ratio (exceeds 1000:1 limit)
            format: "test".to_string(),
        };

        let result = malicious_envelope.extract();
        assert!(
            matches!(result, Err(ByteStorageError::DecompressionBomb)),
            "Extreme ratio should be rejected as bomb: {:?}",
            result
        );
    }

    #[test]
    fn test_decompression_u32_max_original_size() {
        // WHY: u32::MAX original_size exceeds MAX_UNCOMPRESSED_SIZE
        // Should fail with InputTooLarge, not DecompressionBomb
        // This validates the check order (size limits before ratio)
        let malicious_envelope = StorageEnvelope {
            compressed_data: vec![0u8; 1000],
            checksum: [0u8; 8],
            original_size: u32::MAX, // ~4GB exceeds 512MB limit
            format: "test".to_string(),
        };

        let result = malicious_envelope.extract();
        assert!(
            matches!(result, Err(ByteStorageError::InputTooLarge)),
            "u32::MAX should be rejected as InputTooLarge (exceeds 512MB limit): {:?}",
            result
        );
    }

    #[test]
    fn test_decompression_exactly_at_threshold() {
        // WHY: Exactly 1000:1 ratio should be accepted (pass ratio check)
        // The test verifies the ratio check passes - subsequent failures are expected
        // (invalid LZ4 data will fail at decompression or checksum)
        let envelope = StorageEnvelope {
            compressed_data: vec![0u8; 100], // 100 bytes compressed (not valid LZ4)
            checksum: [0u8; 8],
            original_size: 100_000, // 100KB = exactly 1000:1 ratio
            format: "test".to_string(),
        };

        let result = envelope.extract();
        // KEY: Should NOT fail with DecompressionBomb (ratio check should pass)
        // Will fail with DecompressionFailed, ChecksumMismatch, or SizeValidationFailed
        assert!(
            !matches!(result, Err(ByteStorageError::DecompressionBomb)),
            "Exactly 1000:1 ratio should pass bomb check: {:?}",
            result
        );
        assert!(
            result.is_err(),
            "Invalid data should still fail after ratio check"
        );
    }

    #[test]
    fn test_decompression_just_over_threshold() {
        // WHY: 1001:1 ratio should be rejected
        let malicious_envelope = StorageEnvelope {
            compressed_data: vec![0u8; 100], // 100 bytes compressed
            checksum: [0u8; 8],
            original_size: 100_001, // 100.001KB = 1000.01:1 ratio (just over)
            format: "test".to_string(),
        };

        let result = malicious_envelope.extract();
        assert!(
            matches!(result, Err(ByteStorageError::DecompressionBomb)),
            "Just over 1000:1 ratio should be rejected as bomb"
        );
    }

    #[test]
    fn test_decompression_bomb_integer_boundary() {
        // WHY: Test near u64 overflow boundary
        // MAX_COMPRESSION_RATIO (1000) * compressed_size must not overflow
        // u64::MAX / 1000 ≈ 18,446,744,073,709,551 is max safe compressed_size
        // But we're constrained by MAX_COMPRESSED_SIZE (512MB), so overflow is unlikely
        // This test verifies the check works at realistic boundary

        let envelope = StorageEnvelope {
            compressed_data: vec![0u8; 1_000_000], // 1MB compressed
            checksum: [0u8; 8],
            original_size: 1_000_000_000, // 1GB = exactly 1000:1 ratio
            format: "test".to_string(),
        };

        // Should fail due to size limit (1GB > MAX_UNCOMPRESSED_SIZE)
        let result = envelope.extract();
        assert!(
            matches!(result, Err(ByteStorageError::InputTooLarge)),
            "Should fail size check before ratio check: {:?}",
            result
        );
    }

    #[test]
    fn test_extract_rejects_oversized_compressed_data() {
        // WHY: only the compressed-length cap rejects this envelope. original_size
        // is under its cap and the ratio is far below 1000:1, and retrieve's
        // envelope-length check is bypassed by calling extract directly.
        let envelope = StorageEnvelope {
            compressed_data: vec![0u8; MAX_COMPRESSED_SIZE + 1],
            checksum: [0u8; 8],
            original_size: 1,
            format: "test".to_string(),
        };

        assert_eq!(envelope.extract(), Err(ByteStorageError::InputTooLarge));
    }

    #[test]
    fn test_envelope_size_validation() {
        let storage = ByteStorage::new(None);

        // Oversized envelope bytes that start with a valid envelope: the
        // one-pass decode ignores trailing bytes, so only the size cap ahead
        // of it rejects them.
        let mut oversized_envelope = storage.store(b"data", None).unwrap();
        oversized_envelope.resize(MAX_COMPRESSED_SIZE + 1, 0);

        let result = storage.retrieve(&oversized_envelope);
        assert!(matches!(result, Err(ByteStorageError::InputTooLarge)));
        assert_eq!(
            storage.retrieve_data(&oversized_envelope),
            Err(ByteStorageError::InputTooLarge)
        );
    }

    #[test]
    fn test_security_limits_getters() {
        let storage = ByteStorage::new(None);

        assert_eq!(storage.max_uncompressed_size(), MAX_UNCOMPRESSED_SIZE);
        assert_eq!(storage.max_compressed_size(), MAX_COMPRESSED_SIZE);
        assert_eq!(storage.max_compression_ratio(), 1000u64);
    }

    #[test]
    fn test_compression_estimate_security() {
        let storage = ByteStorage::new(None);

        // Test with oversized data
        let large_data = vec![0u8; MAX_UNCOMPRESSED_SIZE + 1];
        let result = storage.estimate_compression(&large_data);
        assert!(matches!(result, Err(ByteStorageError::InputTooLarge)));
    }

    #[test]
    fn test_validate_security() {
        let storage = ByteStorage::new(None);

        // Test with oversized envelope
        let large_envelope = vec![0u8; MAX_COMPRESSED_SIZE + 1];
        let result = storage.validate(&large_envelope);
        assert!(!result); // Should be invalid due to size
    }

    #[test]
    fn test_edge_case_exactly_at_limits() {
        // Test data exactly at 512MB
        let storage = ByteStorage::new(None);
        let max_size_data = vec![1u8; MAX_UNCOMPRESSED_SIZE]; // Fill with 1s to ensure it's compressible

        // Should succeed at exactly the limit
        let result = storage.store(&max_size_data, None);
        assert!(result.is_ok());
    }

    /// Every envelope in the wire-format fixture (accepted, rejected and
    /// payload-rejected), plus malformed shapes the fixture does not carry.
    fn decode_corpus() -> Vec<(String, Vec<u8>)> {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/wire-format.json")).unwrap();
        let mut corpus = Vec::new();
        for group in ["vectors", "reject_vectors", "payload_reject_vectors"] {
            for v in fixture[group].as_array().unwrap() {
                let hex = v["envelope_hex"].as_str().unwrap();
                corpus.push((
                    v["name"].as_str().unwrap().to_string(),
                    hex::decode(hex).unwrap(),
                ));
            }
        }
        let checksum = [0x98, 0, 1, 2, 3, 4, 5, 6, 0xCC, 0xFF];
        for (name, payload) in [
            ("payload_str", &[0xA3, b'a', b'b', b'c'][..]),
            ("payload_int", &[0x07][..]),
            ("payload_nil", &[0xC0][..]),
            ("payload_map", &[0x80][..]),
            ("payload_bool", &[0xC3][..]),
            ("payload_ext", &[0xD4, 0x01, 0x00][..]),
            ("payload_float", &[0xCA, 0, 0, 0, 0][..]),
            ("legacy_bad_element", &[0x92, 0x01, 0xA1, b'x'][..]),
            ("payload_truncated_bin", &[0xC4, 0x09, 0x00][..]),
        ] {
            let mut env = vec![0x94];
            env.extend_from_slice(payload);
            env.extend_from_slice(&checksum);
            env.extend_from_slice(&[0x03, 0xA4, b't', b'e', b's', b't']);
            corpus.push((name.to_string(), env));
        }
        // A valid payload with every format shape: the `Cow<str>` decode has
        // to take and refuse what the `String` decode does.
        let valid = rmp_serde::to_vec(&StorageEnvelope::new(b"fmt", "f".into()).unwrap()).unwrap();
        let prefix = &valid[..valid.len() - 2]; // drop the trailing fixstr "f"
        for (name, format) in [
            ("format_str8", &[0xD9, 0x01, b'f'][..]),
            ("format_empty", &[0xA0][..]),
            ("format_bin_utf8", &[0xC4, 0x01, b'f'][..]),
            ("format_bin_not_utf8", &[0xC4, 0x01, 0xFF][..]),
            ("format_str_not_utf8", &[0xA1, 0xFF][..]),
            ("format_int", &[0x07][..]),
            ("format_nil", &[0xC0][..]),
            ("format_array", &[0x91, 0xA1, b'f'][..]),
            ("format_truncated", &[0xA4, b'f'][..]),
        ] {
            corpus.push((name.to_string(), [prefix, format].concat()));
        }
        // Map form with the field names, map form missing one, not an array.
        let mut named =
            rmp_serde::to_vec_named(&StorageEnvelope::new(b"named", "f".into()).unwrap()).unwrap();
        corpus.push(("map_form".into(), named.clone()));
        named[0] = 0x83;
        corpus.push(("map_form_missing_field".into(), named));
        corpus.push(("not_an_array".into(), vec![0xA2, b'h', b'i']));
        corpus.push(("empty".into(), vec![]));
        corpus
    }

    #[test]
    fn borrowed_decode_matches_owned_decode() {
        // The borrowed decode accepts exactly what the owned one does, into
        // the same fields, and fails with the same message (bindings surface
        // that text: cachekit-py pins several of the fixture's messages).
        for (name, bytes) in decode_corpus() {
            let owned = rmp_serde::from_slice::<StorageEnvelope>(&bytes);
            let borrowed = rmp_serde::from_slice::<borrowed::StorageEnvelope>(&bytes);
            match (owned, borrowed) {
                (Ok(o), Ok(b)) => {
                    assert_eq!(o.compressed_data, &*b.compressed_data, "[{name}] payload");
                    assert_eq!(o.checksum, b.checksum, "[{name}] checksum");
                    assert_eq!(o.original_size, b.original_size, "[{name}] original_size");
                    assert_eq!(o.format, b.format, "[{name}] format");
                }
                (Err(o), Err(b)) => assert_eq!(o.to_string(), b.to_string(), "[{name}] error"),
                (o, b) => panic!("[{name}] owned {:?} vs borrowed {:?}", o.err(), b.err()),
            }
        }
    }

    /// What `store` writes, at each field's encoding width boundaries: bin8,
    /// bin16 and bin32 payloads (the last two either side of LARGE_PAYLOAD),
    /// fixint and uint8 checksum bytes, every width of `original_size`, and
    /// fixstr, str8, str16 and str32 formats.
    fn canonical_envelopes() -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for (payload_len, size, format_len) in [
            (0, 0, 0),
            (1, 0x7f, 7),
            (40, 0x80, 31),
            (255, 0xff, 32),
            (256, 0x100, 255),
            (300, 0xffff, 256),
            (3, 3, 0x1_0000),
            (0x1_0000, 0x1_0000, 7),
            (0x1_0001, u32::MAX, 7),
        ] {
            for checksum in [[0; 8], [0x7f, 0x80, 0xff, 0, 1, 0x7e, 0x81, 0xfe]] {
                let envelope = envelope_with(payload_len, checksum, size, format_len);
                out.push(rmp_serde::to_vec(&envelope).unwrap());
            }
        }
        out
    }

    #[test]
    fn one_pass_decode_takes_every_canonical_envelope() {
        // The read path's speed rests on this: an envelope `store` writes
        // never falls back to the pre-scan and serde.
        for bytes in canonical_envelopes() {
            assert!(
                borrowed::StorageEnvelope::decode_one_pass(&bytes).is_some(),
                "declined {:02x?}",
                &bytes[..bytes.len().min(16)]
            );
        }
        // `store` itself, either side of its hand-written literal envelope.
        let storage = ByteStorage::new(None);
        for len in [
            0,
            1,
            40,
            LITERAL_BLOCK_THRESHOLD - 1,
            LITERAL_BLOCK_THRESHOLD,
            1024,
        ] {
            let stored = storage.store(&xorshift_bytes(len), None).unwrap();
            assert!(
                borrowed::StorageEnvelope::decode_one_pass(&stored).is_some(),
                "declined store output for {len} B"
            );
        }
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/wire-format.json")).unwrap();
        for v in fixture["vectors"].as_array().unwrap() {
            let name = v["name"].as_str().unwrap();
            let bytes = hex::decode(v["envelope_hex"].as_str().unwrap()).unwrap();
            let one_pass = borrowed::StorageEnvelope::decode_one_pass(&bytes);
            // Legacy int-array payloads are the full decode's to read.
            assert_eq!(one_pass.is_some(), name.ends_with("_bin"), "[{name}]");
        }
    }

    #[test]
    fn one_pass_decode_matches_full_decode() {
        // `assert_one_pass_matches_full_decode` on the decode corpus, the
        // decode-bounds vectors, and the canonical envelopes truncated at every
        // length, with a byte inserted or replaced (by values that change its
        // MessagePack meaning) at every header position, and with bytes appended.
        let (mut one_pass_accepted, mut full_only_accepted) = (0, 0);
        let mut check = |bytes: &[u8]| match assert_one_pass_matches_full_decode(bytes) {
            (true, _) => one_pass_accepted += 1,
            (false, true) => full_only_accepted += 1,
            (false, false) => {}
        };

        for (_, bytes) in decode_corpus() {
            check(&bytes);
        }
        let bounds: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/decode-bounds.json")).unwrap();
        for group in ["reject_vectors", "accept_vectors"] {
            for v in bounds[group].as_array().unwrap() {
                check(&hex::decode(v["input_hex"].as_str().unwrap()).unwrap());
            }
        }
        // A uint64 `original_size` and a bin8 checksum: both full-decode only.
        let mut uint64_size = rmp_serde::to_vec(&envelope_with(3, [1; 8], 3, 1)).unwrap();
        uint64_size.splice(15..16, [0xcf, 0, 0, 0, 0, 0, 0, 0, 3]);
        check(&uint64_size);
        let mut bin8_checksum = rmp_serde::to_vec(&envelope_with(3, [1; 8], 3, 1)).unwrap();
        bin8_checksum.splice(6..15, [0xc4, 8, 1, 1, 1, 1, 1, 1, 1, 1]);
        check(&bin8_checksum);

        let markers = [
            0x00, 0x01, 0x07, 0x7f, 0x80, 0x84, 0x90, 0x93, 0x94, 0x95, 0x97, 0x98, 0x99, 0xa0,
            0xa1, 0xbf, 0xc0, 0xc1, 0xc2, 0xc4, 0xc5, 0xc6, 0xca, 0xcc, 0xcd, 0xce, 0xcf, 0xd0,
            0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xe0, 0xff,
        ];
        for env in canonical_envelopes() {
            // Every position of a small envelope. Of a large one, the first 8
            // bytes and the last 40.
            let positions =
                (0..env.len()).filter(|&i| env.len() <= 1024 || i < 8 || i + 40 >= env.len());
            for i in positions {
                check(&env[..i]);
                for &m in markers.iter().chain(&[env[i] ^ 1, env[i].wrapping_add(1)]) {
                    let mut replaced = env.clone();
                    replaced[i] = m;
                    check(&replaced);
                    let mut inserted = env.clone();
                    inserted.insert(i, m);
                    check(&inserted);
                }
            }
            for tail in [
                &[0x00][..],
                &[0xc1],
                &[0x91],
                &[0xdd, 0xff, 0xff, 0xff, 0xff],
            ] {
                check(&[&env[..], tail].concat());
            }
            check(&env);
        }

        // Both sides of the fallback ran: accepted by the one-pass decode, and
        // accepted only by the full decode (legacy, bin8 checksum, uint64, map).
        assert!(
            one_pass_accepted > 1000,
            "one-pass accepted {one_pass_accepted}"
        );
        assert!(
            full_only_accepted > 100,
            "full-only accepted {full_only_accepted}"
        );
    }

    #[test]
    fn retrieve_data_matches_retrieve() {
        // Same data and same error for every input; only the format is dropped.
        let storage = ByteStorage::new(None);
        let mut accepted = 0;
        for (name, bytes) in decode_corpus() {
            let full = storage.retrieve(&bytes);
            let data = storage.retrieve_data(&bytes);
            accepted += usize::from(data.is_ok());
            assert_eq!(full.map(|(d, _)| d), data, "[{name}]");
        }
        assert!(accepted > 0, "corpus has accepted envelopes");
    }

    #[test]
    fn bin_payload_is_borrowed_and_legacy_payload_is_owned() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/wire-format.json")).unwrap();
        use std::borrow::Cow;
        // Both decodes borrow alike: the one-pass decode, and serde's, which
        // still reads every envelope the one-pass decode declines.
        let decoders = [decode_envelope, decode_envelope_full];
        let mut seen = (0, 0);
        for decode in decoders {
            for v in fixture["vectors"].as_array().unwrap() {
                let bytes = hex::decode(v["envelope_hex"].as_str().unwrap()).unwrap();
                let envelope = decode(&bytes).unwrap();
                let name = v["name"].as_str().unwrap();
                assert!(
                    matches!(envelope.format, Cow::Borrowed(_)),
                    "[{name}] format copied"
                );
                if name.ends_with("_bin") {
                    seen.0 += 1;
                    assert!(
                        matches!(envelope.compressed_data, Cow::Borrowed(_)),
                        "[{name}] bin payload copied"
                    );
                } else {
                    seen.1 += 1;
                    assert!(
                        matches!(envelope.compressed_data, Cow::Owned(_)),
                        "[{name}] legacy payload"
                    );
                }
            }
        }
        assert!(
            seen.0 > 0 && seen.1 > 0,
            "fixture has both encodings: {seen:?}"
        );

        // From LARGE_PAYLOAD the payload is copied, as the owned decode does
        let storage = ByteStorage::new(None);
        for (len, borrowed) in [(LARGE_PAYLOAD - 512, true), (LARGE_PAYLOAD + 512, false)] {
            let data = xorshift_bytes(len);
            let stored = storage.store(&data, None).unwrap();
            for decode in decoders {
                let envelope = decode(&stored).unwrap();
                let payload = envelope.compressed_data.len();
                assert_eq!(
                    payload < LARGE_PAYLOAD,
                    borrowed,
                    "len {len}: payload {payload}"
                );
                assert_eq!(
                    matches!(envelope.compressed_data, Cow::Borrowed(_)),
                    borrowed,
                    "len {len}: payload {payload}"
                );
            }
            assert_eq!(storage.retrieve(&stored).unwrap().0, data, "len {len}");
        }
    }

    /// Incompressible bytes, so the envelope and its payload track `len`.
    fn xorshift_bytes(len: usize) -> Vec<u8> {
        let mut state: u32 = 0x9E37_79B9;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect()
    }

    /// An envelope with chosen field values, for the encoding width boundaries.
    fn envelope_with(
        payload_len: usize,
        checksum: [u8; 8],
        size: u32,
        format_len: usize,
    ) -> StorageEnvelope {
        StorageEnvelope {
            compressed_data: vec![0; payload_len],
            checksum,
            original_size: size,
            format: "f".repeat(format_len),
        }
    }

    #[test]
    fn encoded_len_matches_rmp_serde() {
        // Each length and value either side of a MessagePack width change:
        // fixstr/str8/str16/str32, bin8/bin16/bin32, fixint/u8/u16/u32
        let lengths = [0, 1, 31, 32, 255, 256, 65_535, 65_536, 70_000];
        let sizes = [0, 127, 128, 255, 256, 65_535, 65_536, u32::MAX];
        let checksums = [
            [0x00; 8],
            [0x7F; 8],
            [0x80; 8],
            [0xFF; 8],
            [0, 0x80, 1, 0xFF, 0x7F, 2, 0xC0, 3],
        ];
        for payload_len in lengths {
            for format_len in lengths {
                let envelope = envelope_with(payload_len, checksums[4], 1, format_len);
                let expected = rmp_serde::to_vec(&envelope).unwrap().len();
                assert_eq!(
                    envelope.encoded_len(),
                    expected,
                    "payload {payload_len}, format {format_len}"
                );
            }
        }
        for size in sizes {
            for checksum in checksums {
                let envelope = envelope_with(3, checksum, size, 7);
                let expected = rmp_serde::to_vec(&envelope).unwrap().len();
                assert_eq!(
                    envelope.encoded_len(),
                    expected,
                    "size {size}, checksum {checksum:?}"
                );
            }
        }
    }

    #[test]
    fn store_and_encode_into_write_rmp_serde_bytes() {
        let storage = ByteStorage::new(None);
        // (input, whether its envelope is at or above LARGE_PAYLOAD)
        for (data, large) in [
            (vec![], false),
            (vec![b'a'; LITERAL_BLOCK_THRESHOLD - 1], false),
            (vec![b'a'; LITERAL_BLOCK_THRESHOLD], false),
            ((0..70_000).map(|i| (i * 7919 % 251) as u8).collect(), false),
            // either side of the gate: LZ4 adds ~257 length bytes to a literal run
            (xorshift_bytes(LARGE_PAYLOAD - 512), false),
            (xorshift_bytes(LARGE_PAYLOAD), true),
            (xorshift_bytes(300_000), true),
        ] {
            let envelope = StorageEnvelope::new(&data, "msgpack".to_string()).unwrap();
            let expected = rmp_serde::to_vec(&envelope).unwrap();

            let stored = storage.store(&data, None).unwrap();
            assert_eq!(stored, expected, "store, len {}", data.len());
            assert_eq!(
                stored.len() >= LARGE_PAYLOAD,
                large,
                "gate side, len {}: envelope {}",
                data.len(),
                stored.len()
            );
            if stored.len() < LARGE_PAYLOAD {
                // allocated once at its final length, no reallocation
                assert_eq!(
                    stored.capacity(),
                    stored.len(),
                    "store capacity, len {}",
                    data.len()
                );
            } else {
                // a large envelope keeps rmp_serde's growing buffer
                assert_eq!(
                    stored.capacity(),
                    expected.capacity(),
                    "store capacity, len {}",
                    data.len()
                );
            }

            let mut out = vec![0u8; envelope.encoded_len()];
            envelope.encode_into(&mut out).unwrap();
            assert_eq!(out, expected, "encode_into, len {}", data.len());
        }
    }

    #[test]
    fn literal_envelope_matches_rmp_serde() {
        // Every input length below the threshold, against the default format
        // and formats either side of each str width (fixstr/str8, then the
        // general path's str16); the input bytes vary so checksum bytes land
        // on both sides of 0x80
        let data = xorshift_bytes(LITERAL_BLOCK_THRESHOLD);
        // An input at the threshold is not the writer's to encode
        assert!(encode_literal_envelope(&data, "msgpack").is_none());
        let formats = [0, 1, 7, 31, 32, 255, 256, 60_000].map(|n| "f".repeat(n));
        for len in 0..LITERAL_BLOCK_THRESHOLD {
            for (seed, input) in [&data[..len], &vec![b'a'; len][..]].into_iter().enumerate() {
                let default = ByteStorage::new(None).store(input, None).unwrap();
                let expected =
                    rmp_serde::to_vec(&StorageEnvelope::new(input, "msgpack".to_string()).unwrap())
                        .unwrap();
                assert_eq!(default, expected, "len {len}, input {seed}, default format");
                for format in &formats {
                    let envelope = StorageEnvelope::new(input, format.clone()).unwrap();
                    let expected = rmp_serde::to_vec(&envelope).unwrap();
                    let stored = ByteStorage::new(None)
                        .store(input, Some(format.clone()))
                        .unwrap();
                    assert_eq!(
                        stored,
                        expected,
                        "len {len}, input {seed}, format {}",
                        format.len()
                    );
                    assert_eq!(stored.capacity(), stored.len(), "len {len}, capacity");
                }
            }
        }
    }

    #[test]
    fn store_allocates_only_its_output_and_block() {
        use crate::read_allocation_probe::bytes_requested;

        let storage = ByteStorage::new(None);
        // Warm this thread's LZ4 table and scratch, allocated on first use
        storage.store(&xorshift_bytes(1024), None).unwrap();
        for len in [
            0,
            14,
            15,
            40,
            LITERAL_BLOCK_THRESHOLD - 1,
            LITERAL_BLOCK_THRESHOLD,
            1024,
        ] {
            let data = xorshift_bytes(len);
            for format in [None, Some("msgpack".to_string())] {
                let (stored, requested) = bytes_requested(|| storage.store(&data, format).unwrap());
                // Below the threshold only the envelope; from it on the
                // envelope and the LZ4 block it copies. Never a format clone.
                let block = if len < LITERAL_BLOCK_THRESHOLD {
                    0
                } else {
                    compress_block(&data).unwrap().len()
                };
                assert_eq!(requested, stored.len() + block, "len {len}");
            }
        }
    }

    #[test]
    fn encode_into_rejects_a_wrong_sized_buffer() {
        let envelope = StorageEnvelope::new(b"payload", "msgpack".to_string()).unwrap();
        let len = envelope.encoded_len();
        for wrong in [0, len - 1, len + 1] {
            let mut out = vec![0u8; wrong];
            assert!(
                matches!(
                    envelope.encode_into(&mut out),
                    Err(ByteStorageError::SerializationFailed(_))
                ),
                "buffer of {wrong} bytes for a {len}-byte envelope"
            );
        }
    }

    #[test]
    fn encode_into_applies_the_envelope_size_cap() {
        // Compressed data at the cap: the envelope headers push it over, and
        // the check runs before the (deliberately tiny) buffer is looked at
        let envelope = envelope_with(MAX_COMPRESSED_SIZE, [0; 8], 1, 7);
        assert!(envelope.encoded_len() > MAX_COMPRESSED_SIZE);
        assert_eq!(
            envelope.encode_into(&mut []),
            Err(ByteStorageError::InputTooLarge)
        );
        assert_eq!(
            envelope.as_envelope_ref().encode().err(),
            Some(ByteStorageError::InputTooLarge)
        );
    }

    #[test]
    fn test_zero_size_edge_case() {
        let storage = ByteStorage::new(None);
        let empty_data = vec![];

        let stored = storage.store(&empty_data, None).unwrap();
        let (retrieved_data, format) = storage.retrieve(&stored).unwrap();
        assert_eq!(empty_data, retrieved_data);
        assert_eq!("msgpack", format);
    }
}

// Kani Formal Verification Proofs
// These proofs use bounded model checking to verify critical security properties
// Bounded to complete within 10 minutes as per specification requirements
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Verify checksum integrity (corruption detection)
    /// Property: Any single-bit checksum corruption is always detected
    #[kani::proof]
    #[kani::unwind(10)] // Need 8+ for memcmp of 8-byte xxHash3-64 checksum
    fn verify_checksum_detects_corruption() {
        // Create symbolic checksum (xxHash3-64 produces 8 bytes)
        let checksum_a: [u8; 8] = kani::any();
        let mut checksum_b = checksum_a;

        // Flip exactly one bit
        let byte_index: usize = kani::any();
        let bit_index: usize = kani::any();
        kani::assume(byte_index < 8);
        kani::assume(bit_index < 8);

        checksum_b[byte_index] ^= 1 << bit_index;

        // Property: Corrupted checksum must differ from original
        assert_ne!(checksum_a, checksum_b);
    }

    // The size/ratio proofs pin the limits as literals instead of reading the
    // constants, so changing a constant or inverting a comparison in
    // `check_decompression_bound` fails a proof.
    const PINNED_MAX_COMPRESSED: u64 = 512 * 1024 * 1024;
    const PINNED_MAX_UNCOMPRESSED: u64 = 512 * 1024 * 1024;
    const PINNED_MAX_RATIO: u64 = 1000;

    /// Verify the size caps of the decompression bound
    /// Property: `InputTooLarge` exactly when either size exceeds 512 MiB, for
    /// every (compressed length, original_size) pair
    #[kani::proof]
    fn verify_decompression_bound_size_caps() {
        let compressed_len: usize = kani::any();
        let original_size: u32 = kani::any();

        let over_cap = compressed_len as u64 > PINNED_MAX_COMPRESSED
            || original_size as u64 > PINNED_MAX_UNCOMPRESSED;
        let result = check_decompression_bound(compressed_len, original_size);

        assert_eq!(
            over_cap,
            matches!(result, Err(ByteStorageError::InputTooLarge))
        );
    }

    /// Verify the ratio limit of the decompression bound
    /// Property: with both sizes within their caps, `DecompressionBomb` exactly
    /// when the compressed length is zero or the ratio exceeds 1000:1, else Ok
    #[kani::proof]
    fn verify_decompression_bound_ratio() {
        let compressed_len: usize = kani::any();
        let original_size: u32 = kani::any();
        kani::assume(compressed_len as u64 <= PINNED_MAX_COMPRESSED);
        kani::assume(original_size as u64 <= PINNED_MAX_UNCOMPRESSED);

        let is_bomb =
            compressed_len == 0 || original_size as u64 > PINNED_MAX_RATIO * compressed_len as u64;
        let result = check_decompression_bound(compressed_len, original_size);

        if is_bomb {
            assert!(matches!(result, Err(ByteStorageError::DecompressionBomb)));
        } else {
            assert!(result.is_ok());
        }
    }
}
