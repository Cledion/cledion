//! Keys and sealed bytes for the Cledion platform.
//!
//! One 32-byte master key, given by the caller. Everything else is derived from it with
//! HKDF-SHA256, one subkey per purpose: the SQLCipher database key, the key for sealed capture
//! files, and so on. Sealed bytes are AES-256-GCM with the purpose bound as
//! associated data, so a blob sealed for one purpose cannot be opened under another.
//!
//! Nothing in this crate logs, prints or formats key material. Errors carry codes, not bytes.

use std::fmt;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use rand::RngCore as _;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Magic bytes that open every sealed blob. The trailing digit is the wire-format version.
pub const MAGIC: &[u8; 4] = b"CLD1";
/// AES-GCM nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// AES-GCM authentication tag length in bytes.
pub const TAG_LEN: usize = 16;
/// Bytes a sealed blob adds on top of the plaintext: magic + nonce + tag.
pub const OVERHEAD: usize = MAGIC.len() + NONCE_LEN + TAG_LEN;

/// What can go wrong. Variants never carry key material or plaintext.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// A sealed blob has the wrong shape.
    #[error("format: {0}")]
    Format(&'static str),
    /// Authentication failed: wrong key, wrong purpose or tampered bytes.
    #[error("decrypt: authentication failed")]
    Decrypt,
    /// A file could not be read or written.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// The 32-byte master key. Zeroed on drop; never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

impl MasterKey {
    /// A fresh random key, not stored anywhere.
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// A key from known bytes (tests, migrations).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// A 32-byte subkey for `purpose`, via HKDF-SHA256 with `purpose` as the info string.
    pub fn subkey(&self, purpose: &str) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(None, &self.0);
        let mut okm = Zeroizing::new([0u8; 32]);
        // A 32-byte output is always within HKDF-SHA256's 255 * 32 limit.
        if hk.expand(purpose.as_bytes(), okm.as_mut()).is_err() {
            unreachable!("HKDF-SHA256 can always expand 32 bytes");
        }
        okm
    }

    /// The SQLCipher key as 64 hex characters, for `PRAGMA key = "x'<hex>'"`.
    pub fn db_key_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.subkey("sqlcipher").as_ref()))
    }

    /// Seals `plaintext` for `purpose`: `CLD1` + 12-byte random nonce + ciphertext + tag.
    pub fn seal(&self, purpose: &str, plaintext: &[u8]) -> Vec<u8> {
        let cipher = self.cipher(purpose);
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from(nonce_bytes);
        let payload = Payload {
            msg: plaintext,
            aad: purpose.as_bytes(),
        };
        let mut out = Vec::with_capacity(plaintext.len() + OVERHEAD);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&nonce_bytes);
        match cipher.encrypt(&nonce, payload) {
            Ok(ct) => out.extend_from_slice(&ct),
            // AES-GCM encryption only fails when the message exceeds 2^36 bytes.
            Err(_) => unreachable!("AES-GCM encryption of an in-memory buffer cannot fail"),
        }
        out
    }

    /// Opens bytes produced by [`seal`](Self::seal) under the same `purpose`.
    pub fn open(&self, purpose: &str, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if sealed.len() < OVERHEAD {
            return Err(CryptoError::Format("sealed blob too short"));
        }
        if &sealed[..MAGIC.len()] != MAGIC {
            return Err(CryptoError::Format("sealed blob has no CLD1 magic"));
        }
        let nonce_bytes: [u8; NONCE_LEN] = sealed[MAGIC.len()..MAGIC.len() + NONCE_LEN]
            .try_into()
            .map_err(|_| CryptoError::Format("sealed blob nonce"))?;
        let nonce = Nonce::from(nonce_bytes);
        let payload = Payload {
            msg: &sealed[MAGIC.len() + NONCE_LEN..],
            aad: purpose.as_bytes(),
        };
        self.cipher(purpose)
            .decrypt(&nonce, payload)
            .map_err(|_| CryptoError::Decrypt)
    }

    /// Seals `plaintext` and writes it to `path` (mode 0o600 on unix), replacing any file there.
    pub fn seal_to_path(
        &self,
        purpose: &str,
        plaintext: &[u8],
        path: &Path,
    ) -> Result<(), CryptoError> {
        let sealed = self.seal(purpose, plaintext);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        std::io::Write::write_all(&mut file, &sealed)?;
        file.sync_all()?;
        Ok(())
    }

    /// Reads a file written by [`seal_to_path`](Self::seal_to_path) and opens it.
    pub fn open_path(&self, purpose: &str, path: &Path) -> Result<Vec<u8>, CryptoError> {
        let sealed = std::fs::read(path)?;
        self.open(purpose, &sealed)
    }

    fn cipher(&self, purpose: &str) -> Aes256Gcm {
        let key = self.subkey(purpose);
        match Aes256Gcm::new_from_slice(key.as_ref()) {
            Ok(c) => c,
            Err(_) => unreachable!("a 32-byte subkey is a valid AES-256 key"),
        }
    }
}

/// HMAC-SHA256 of `message` under `key`, as 64 hex characters.
pub fn hmac_sha256_hex(key: &[u8; 32], message: &[u8]) -> String {
    use hkdf::hmac::{Hmac, KeyInit, Mac};
    let mut mac = match <Hmac<Sha256> as KeyInit>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC takes a key of any length"),
    };
    Mac::update(&mut mac, message);
    hex::encode(Mac::finalize(mac).into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MasterKey {
        MasterKey::from_bytes([7u8; 32])
    }

    #[test]
    fn seal_open_round_trip() {
        let k = key();
        let sealed = k.seal("frames", b"hello frames");
        assert_eq!(&sealed[..4], b"CLD1");
        assert_eq!(sealed.len(), b"hello frames".len() + OVERHEAD);
        assert_eq!(k.open("frames", &sealed).unwrap(), b"hello frames");
        // Empty plaintext is fine too.
        let sealed = k.seal("frames", b"");
        assert_eq!(k.open("frames", &sealed).unwrap(), b"");
    }

    #[test]
    fn nonces_differ_between_seals() {
        let k = key();
        let a = k.seal("frames", b"same");
        let b = k.seal("frames", b"same");
        assert_ne!(a, b);
    }

    #[test]
    fn wrong_purpose_fails() {
        let k = key();
        let sealed = k.seal("frames", b"secret");
        assert!(matches!(
            k.open("transcripts", &sealed),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn wrong_key_fails() {
        let sealed = key().seal("frames", b"secret");
        let other = MasterKey::from_bytes([8u8; 32]);
        assert!(matches!(
            other.open("frames", &sealed),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn tampered_byte_fails() {
        let k = key();
        let mut sealed = k.seal("frames", b"secret payload");
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(matches!(
            k.open("frames", &sealed),
            Err(CryptoError::Decrypt)
        ));
        let mut sealed = k.seal("frames", b"secret payload");
        sealed[MAGIC.len() + NONCE_LEN] ^= 0x80;
        assert!(matches!(
            k.open("frames", &sealed),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn bad_format_is_reported() {
        let k = key();
        assert!(matches!(
            k.open("frames", b"CLD1"),
            Err(CryptoError::Format(_))
        ));
        let mut sealed = k.seal("frames", b"x");
        sealed[0] = b'X';
        assert!(matches!(
            k.open("frames", &sealed),
            Err(CryptoError::Format(_))
        ));
    }

    #[test]
    fn subkeys_differ_by_purpose() {
        let k = key();
        let a = k.subkey("sqlcipher");
        let b = k.subkey("frames");
        assert_ne!(*a, *b);
        assert_eq!(*a, *k.subkey("sqlcipher"));
        assert_ne!(*a, k.0);
    }

    #[test]
    fn db_key_hex_is_64_hex_chars() {
        let hex = key().db_key_hex();
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(*hex, hex::encode(key().subkey("sqlcipher").as_ref()));
    }

    #[test]
    fn debug_hides_bytes() {
        assert_eq!(format!("{:?}", key()), "MasterKey(..)");
    }

    #[test]
    fn seal_to_path_and_open_path() {
        let dir = std::env::temp_dir().join(format!("cledion-crypto-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blob.cld");
        let k = key();
        k.seal_to_path("frames", b"on disk", &path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(k.open_path("frames", &path).unwrap(), b"on disk");
        assert!(matches!(
            k.open_path("frames", &dir.join("missing")),
            Err(CryptoError::Io(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hmac_is_hkdfs_extract_step_and_differs_by_key() {
        let k = [9u8; 32];
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&k), b"Route ticket 4");
        assert_eq!(hmac_sha256_hex(&k, b"Route ticket 4"), hex::encode(prk));
        assert_ne!(
            hmac_sha256_hex(&k, b"Route ticket 4"),
            hmac_sha256_hex(&[8u8; 32], b"Route ticket 4")
        );
    }
}
