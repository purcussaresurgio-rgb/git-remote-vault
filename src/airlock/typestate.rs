use std::marker::PhantomData;
use zeroize::{Zeroize, ZeroizeOnDrop};
use crate::airlock::scanner::SecretScanner;
use crate::crypto::cipher;
use crate::error::VaultError;

pub struct Raw;
pub struct Scanned;
pub struct Signed;
pub struct Encrypted;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultKey(pub [u8; 32]);

pub struct Packfile<State> {
    bytes: Vec<u8>,
    signature: Option<Vec<u8>>,
    _state: PhantomData<State>,
}

impl Packfile<Raw> {
    #[must_use]
    pub const fn ingest(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            signature: None,
            _state: PhantomData,
        }
    }

    /// Scans the uncompressed Git object stream before allowing the packfile to advance.
    pub fn scan(
        self,
        scanner: &SecretScanner,
        uncompressed_objects: &[u8],
    ) -> Result<Packfile<Scanned>, VaultError> {
        scanner.inspect(uncompressed_objects)?;
        Ok(Packfile {
            bytes: self.bytes,
            signature: None,
            _state: PhantomData,
        })
    }
}

impl Packfile<Scanned> {
    pub fn sign<F>(self, sign_fn: F) -> Result<Packfile<Signed>, VaultError>
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>, VaultError>,
    {
        let sig = sign_fn(&self.bytes)?;
        Ok(Packfile {
            bytes: self.bytes,
            signature: Some(sig),
            _state: PhantomData,
        })
    }
}

impl Packfile<Signed> {
    pub fn seal(mut self, key: &VaultKey) -> Result<Packfile<Encrypted>, VaultError> {
        let sig = self
            .signature
            .as_deref()
            .ok_or_else(|| VaultError::Crypto("missing signature before sealing".into()))?;

        let sealed = cipher::seal_packfile(&self.bytes, sig, &key.0)?;
        self.bytes.zeroize();

        Ok(Packfile {
            bytes: sealed,
            signature: None,
            _state: PhantomData,
        })
    }
}

impl Packfile<Encrypted> {
    #[must_use]
    pub fn from_ciphertext(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            signature: None,
            _state: PhantomData,
        }
    }

    #[must_use]
    pub fn into_ciphertext(self) -> Vec<u8> {
        self.bytes
    }

    pub fn unseal(self, key: &VaultKey, expected_aad: &[u8]) -> Result<Vec<u8>, VaultError> {
        cipher::unseal_packfile(&self.bytes, expected_aad, &key.0)
    }
}
