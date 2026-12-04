use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroize;
use crate::error::VaultError;

const NONCE_LEN: usize = 24;
const CONTEXT_STRING: &str = "git-remote-vault v1 packfile aead";

/// Encrypts packfile bytes and binds the signature as authenticated associated data (AAD).
/// Output wire format: [24-byte random XNonce] || [Ciphertext + 16-byte Poly1305 Tag]
pub fn seal_packfile(
    plaintext: &[u8],
    signature_aad: &[u8],
    master_key: &[u8; 32],
) -> Result<Vec<u8>, VaultError> {
    let mut subkey = blake3::derive_key(CONTEXT_STRING, master_key);
    let cipher = XChaCha20Poly1305::new((&subkey).into());
    subkey.zeroize();

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: signature_aad,
            },
        )
        .map_err(|_| VaultError::Crypto("AEAD encryption failed".into()))?;

    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Verifies the Poly1305 authentication tag and decrypts the packfile bytes.
pub fn unseal_packfile(
    wire_bytes: &[u8],
    signature_aad: &[u8],
    master_key: &[u8; 32],
) -> Result<Vec<u8>, VaultError> {
    if wire_bytes.len() <= NONCE_LEN {
        return Err(VaultError::Crypto("ciphertext too short to contain nonce".into()));
    }

    let (nonce_bytes, ciphertext) = wire_bytes.split_at(NONCE_LEN);
    let nonce = XNonce::from_slice(nonce_bytes);

    let mut subkey = blake3::derive_key(CONTEXT_STRING, master_key);
    let cipher = XChaCha20Poly1305::new((&subkey).into());
    subkey.zeroize();

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: signature_aad,
            },
        )
        .map_err(|_| VaultError::Crypto("AEAD authentication failed: tampered data or wrong key".into()))
}
