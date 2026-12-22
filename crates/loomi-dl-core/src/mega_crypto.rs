use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit, KeyIvInit, StreamCipher, StreamCipherSeek};
use ctr::Ctr64BE;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{ErrorCode, LoomiError, LoomiResult};

type MegaCtr = Ctr64BE<Aes128>;

/// Parameters for Mega `AES-128-CTR` streaming decryption and `CBC-MAC` verification.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MegaCryptoParams {
    /// 16-byte AES-128 file key encoded as hex or raw bytes helper.
    pub key_hex: String,
    /// 8-byte CTR nonce / IV encoded as hex.
    pub iv_hex: String,
    /// 8-byte expected meta-MAC encoded as hex (computed from chunked CBC-MAC).
    pub meta_mac_hex: String,
}

impl MegaCryptoParams {
    pub fn from_raw(key: [u8; 16], iv: [u8; 8], meta_mac: [u8; 8]) -> Self {
        Self {
            key_hex: hex::encode(key),
            iv_hex: hex::encode(iv),
            meta_mac_hex: hex::encode(meta_mac),
        }
    }

    /// Parses a standard Mega 32-byte decoded node key (k0..k3 ^ k4..k7, iv = k4..k5, meta_mac = k6..k7).
    pub fn from_node_key_32(raw: &[u8]) -> LoomiResult<Self> {
        if raw.len() != 32 {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "mega node key must be exactly 32 bytes",
            ));
        }
        let mut key = [0u8; 16];
        for i in 0..16 {
            key[i] = raw[i] ^ raw[i + 16];
        }
        let mut iv = [0u8; 8];
        iv.copy_from_slice(&raw[16..24]);
        let mut meta_mac = [0u8; 8];
        meta_mac.copy_from_slice(&raw[24..32]);
        Ok(Self::from_raw(key, iv, meta_mac))
    }

    pub fn decode(&self) -> LoomiResult<([u8; 16], [u8; 8], [u8; 8])> {
        let key_vec = hex::decode(self.key_hex.trim())
            .map_err(|_| LoomiError::new(ErrorCode::InvalidArgument, "invalid mega key_hex"))?;
        let iv_vec = hex::decode(self.iv_hex.trim())
            .map_err(|_| LoomiError::new(ErrorCode::InvalidArgument, "invalid mega iv_hex"))?;
        let mac_vec = hex::decode(self.meta_mac_hex.trim()).map_err(|_| {
            LoomiError::new(ErrorCode::InvalidArgument, "invalid mega meta_mac_hex")
        })?;
        if key_vec.len() != 16 || iv_vec.len() != 8 || mac_vec.len() != 8 {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "mega key/iv/mac must be 16/8/8 bytes",
            ));
        }
        let mut key = [0u8; 16];
        let mut iv = [0u8; 8];
        let mut mac = [0u8; 8];
        key.copy_from_slice(&key_vec);
        iv.copy_from_slice(&iv_vec);
        mac.copy_from_slice(&mac_vec);
        Ok((key, iv, mac))
    }
}

/// Streaming random-access Mega decryptor and CBC-MAC verifier (`<= 1 MiB` buffer).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MegaDecryptor {
    key: [u8; 16],
    iv: [u8; 8],
    expected_mac: [u8; 8],
}

impl MegaDecryptor {
    pub fn new(params: &MegaCryptoParams) -> LoomiResult<Self> {
        let (key, iv, expected_mac) = params.decode()?;
        Ok(Self {
            key,
            iv,
            expected_mac,
        })
    }

    fn full_iv(&self) -> [u8; 16] {
        let mut full = [0u8; 16];
        full[..8].copy_from_slice(&self.iv);
        full
    }

    /// Decrypts (or symmetrically encrypts) `buf` corresponding to absolute file offset `byte_offset`.
    /// Safe for concurrent HTTP Range chunks starting at arbitrary byte offsets.
    pub fn decrypt_chunk(&self, byte_offset: u64, buf: &mut [u8]) {
        let mut cipher = MegaCtr::new(&self.key.into(), &self.full_iv().into());
        cipher.seek(byte_offset);
        cipher.apply_keystream(buf);
    }

    /// Computes Mega's chunked `CBC-MAC` over an in-memory plaintext slice.
    pub fn compute_cbc_mac_bytes(&self, plaintext: &[u8]) -> [u8; 8] {
        let cipher = Aes128::new(&self.key.into());
        let mut file_mac = [0u8; 16];
        let mut offset = 0usize;
        let mut chunk_size = 131_072usize; // 128 KiB

        while offset < plaintext.len() {
            let end = (offset + chunk_size).min(plaintext.len());
            let mut chunk_mac = [0u8; 16];
            chunk_mac[0..8].copy_from_slice(&self.iv);
            chunk_mac[8..16].copy_from_slice(&self.iv);

            for block in plaintext[offset..end].chunks(16) {
                for (i, b) in block.iter().enumerate() {
                    chunk_mac[i] ^= *b;
                }
                cipher.encrypt_block((&mut chunk_mac).into());
            }

            for i in 0..16 {
                file_mac[i] ^= chunk_mac[i];
            }
            cipher.encrypt_block((&mut file_mac).into());

            offset = end;
            if chunk_size < 1_048_576 {
                chunk_size += 131_072;
            }
        }

        fold_meta_mac(&file_mac)
    }

    /// Streams `path` in bounded `<= 1 MiB` chunks and verifies Mega's `CBC-MAC`.
    /// Returns `INTEGRITY_CHECK_FAILED(36)` on mismatch.
    pub fn verify_cbc_mac_file(&self, path: &Path) -> LoomiResult<()> {
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(0))?;
        let cipher = Aes128::new(&self.key.into());
        let mut file_mac = [0u8; 16];
        let mut chunk_size = 131_072usize;
        let mut buf = vec![0u8; 1_048_576]; // Bounded 1 MiB buffer (well under 8 MiB limit)

        loop {
            let mut filled = 0usize;
            while filled < chunk_size {
                let n = file.read(&mut buf[filled..chunk_size])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }

            let mut chunk_mac = [0u8; 16];
            chunk_mac[0..8].copy_from_slice(&self.iv);
            chunk_mac[8..16].copy_from_slice(&self.iv);

            for block in buf[..filled].chunks(16) {
                for (i, b) in block.iter().enumerate() {
                    chunk_mac[i] ^= *b;
                }
                cipher.encrypt_block((&mut chunk_mac).into());
            }

            for i in 0..16 {
                file_mac[i] ^= chunk_mac[i];
            }
            cipher.encrypt_block((&mut file_mac).into());

            if filled < chunk_size {
                break;
            }
            if chunk_size < 1_048_576 {
                chunk_size += 131_072;
            }
        }

        let actual = fold_meta_mac(&file_mac);
        if actual.ct_eq(&self.expected_mac).unwrap_u8() != 1 {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                "mega CBC-MAC integrity verification failed",
            ));
        }
        Ok(())
    }
}

fn fold_meta_mac(file_mac: &[u8; 16]) -> [u8; 8] {
    let mut out = [0u8; 8];
    for i in 0..4 {
        out[i] = file_mac[i] ^ file_mac[i + 4];
        out[i + 4] = file_mac[i + 8] ^ file_mac[i + 12];
    }
    out
}
