use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroize;
use crate::error::VaultError;

const ENVELOPE_CONTEXT: &str = "git-remote-vault v2 x25519 dek wrap";
const RECIPIENT_PREFIX: &str = "vault:x25519:";

pub fn format_recipient_pubkey(pub_bytes: &[u8; 32]) -> String {
    format!("{RECIPIENT_PREFIX}{}", hex::encode(pub_bytes))
}

pub fn parse_recipient_pubkey(encoded: &str) -> Result<[u8; 32], VaultError> {
    let trimmed = encoded.trim();
    let hex_part = trimmed.strip_prefix(RECIPIENT_PREFIX).unwrap_or(trimmed);
    let bytes = hex::decode(hex_part)
        .map_err(|_| VaultError::Crypto("Invalid hex in recipient X25519 public key".into()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| VaultError::Crypto("Recipient X25519 public key must be 32 bytes".into()))?;
    Ok(arr)
}

pub fn wrap_dek_for_recipient(
    repo_dek: &[u8; 32],
    recipient_pub_bytes: &[u8; 32],
) -> Result<String, VaultError> {
    let recipient_pub = PublicKey::from(*recipient_pub_bytes);
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_pub = PublicKey::from(&ephemeral_secret);

    let shared = ephemeral_secret.diffie_hellman(&recipient_pub);
    let mut wrap_key = blake3::derive_key(ENVELOPE_CONTEXT, shared.as_bytes());
    let cipher = XChaCha20Poly1305::new((&wrap_key).into());
    wrap_key.zeroize();

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: repo_dek,
                aad: recipient_pub_bytes,
            },
        )
        .map_err(|_| VaultError::Crypto("Failed to wrap repository DEK for recipient".into()))?;

    Ok(format!(
        "{}:{}:{}:{}",
        hex::encode(recipient_pub_bytes),
        hex::encode(ephemeral_pub.as_bytes()),
        hex::encode(nonce_bytes),
        hex::encode(ciphertext)
    ))
}

pub fn unwrap_dek_from_manifest(
    manifest: &str,
    our_secret: &StaticSecret,
) -> Result<[u8; 32], VaultError> {
    let our_pub = PublicKey::from(our_secret);
    let our_pub_bytes = our_pub.to_bytes();
    let our_pub_hex = hex::encode(our_pub_bytes);

    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() != 4 || parts[0] != our_pub_hex {
            continue;
        }

        let eph_vec = hex::decode(parts[1])
            .map_err(|_| VaultError::Crypto("Invalid ephemeral key hex in manifest".into()))?;
        let eph_arr: [u8; 32] = eph_vec
            .try_into()
            .map_err(|_| VaultError::Crypto("Invalid ephemeral key length in manifest".into()))?;
        let eph_pub = PublicKey::from(eph_arr);

        let nonce_vec = hex::decode(parts[2])
            .map_err(|_| VaultError::Crypto("Invalid nonce hex in manifest".into()))?;
        let nonce_arr: [u8; 24] = nonce_vec
            .try_into()
            .map_err(|_| VaultError::Crypto("Invalid nonce length in manifest".into()))?;
        let nonce = XNonce::from_slice(&nonce_arr);

        let ct = hex::decode(parts[3])
            .map_err(|_| VaultError::Crypto("Invalid wrapped ciphertext hex in manifest".into()))?;

        let shared = our_secret.diffie_hellman(&eph_pub);
        let mut wrap_key = blake3::derive_key(ENVELOPE_CONTEXT, shared.as_bytes());
        let cipher = XChaCha20Poly1305::new((&wrap_key).into());
        wrap_key.zeroize();

        let mut plain = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ct,
                    aad: &our_pub_bytes,
                },
            )
            .map_err(|_| VaultError::Crypto("Failed to decrypt repository DEK envelope".into()))?;

        let dek: [u8; 32] = plain
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::Crypto("Unwrapped DEK has invalid length".into()))?;
        plain.zeroize();
        return Ok(dek);
    }

    Err(VaultError::Crypto(
        "Access denied: your X25519 key is not listed in .vault-recipients".into(),
    ))
}

pub fn list_manifest_recipients(manifest: &str) -> Result<Vec<[u8; 32]>, VaultError> {
    let mut keys = Vec::new();
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((pub_hex, _)) = trimmed.split_once(':') {
            let decoded = hex::decode(pub_hex)
                .map_err(|_| VaultError::Crypto("Invalid recipient hex in manifest".into()))?;
            let arr: [u8; 32] = decoded
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid recipient key length in manifest".into()))?;
            if !keys.contains(&arr) {
                keys.push(arr);
            }
        }
    }
    Ok(keys)
}
