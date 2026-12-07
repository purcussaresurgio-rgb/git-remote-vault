use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroize;
use crate::error::VaultError;

const ENVELOPE_CONTEXT: &str = "git-remote-vault v2 x25519 dek wrap";
const MANIFEST_SIG_CONTEXT: &str = "git-remote-vault v3 manifest auth";
const MANIFEST_HEADER: &str = "# git-remote-vault v3 envelope recipients";
const V3_PREFIX: &str = "vault:v3:";
const LEGACY_X25519_PREFIX: &str = "vault:x25519:";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CollaboratorKeys {
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
}

pub fn format_collaborator_pubkey(ed25519_pub: &[u8; 32], x25519_pub: &[u8; 32]) -> String {
    format!(
        "{V3_PREFIX}{}:{}",
        hex::encode(ed25519_pub),
        hex::encode(x25519_pub)
    )
}

pub fn parse_collaborator_pubkey(encoded: &str) -> Result<CollaboratorKeys, VaultError> {
    let trimmed = encoded.trim();
    if let Some(rest) = trimmed.strip_prefix(V3_PREFIX) {
        let (ed_hex, x_hex) = rest.split_once(':').ok_or_else(|| {
            VaultError::Crypto("Invalid vault:v3 collaborator key format (expected ed25519:x25519)".into())
        })?;
        let ed_bytes: [u8; 32] = hex::decode(ed_hex)
            .map_err(|_| VaultError::Crypto("Invalid hex in Ed25519 collaborator key".into()))?
            .try_into()
            .map_err(|_| VaultError::Crypto("Ed25519 collaborator key must be 32 bytes".into()))?;
        let x_bytes: [u8; 32] = hex::decode(x_hex)
            .map_err(|_| VaultError::Crypto("Invalid hex in X25519 collaborator key".into()))?
            .try_into()
            .map_err(|_| VaultError::Crypto("X25519 collaborator key must be 32 bytes".into()))?;
        return Ok(CollaboratorKeys {
            ed25519_pub: ed_bytes,
            x25519_pub: x_bytes,
        });
    }

    let hex_part = trimmed.strip_prefix(LEGACY_X25519_PREFIX).unwrap_or(trimmed);
    let x_bytes: [u8; 32] = hex::decode(hex_part)
        .map_err(|_| VaultError::Crypto("Invalid hex in recipient X25519 public key".into()))?
        .try_into()
        .map_err(|_| VaultError::Crypto("Recipient X25519 public key must be 32 bytes".into()))?;
    Ok(CollaboratorKeys {
        ed25519_pub: [0u8; 32],
        x25519_pub: x_bytes,
    })
}

pub fn wrap_dek_for_recipient(
    repo_dek: &[u8; 32],
    recipient: &CollaboratorKeys,
) -> Result<String, VaultError> {
    let recipient_pub = PublicKey::from(recipient.x25519_pub);
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_pub = PublicKey::from(&ephemeral_secret);

    let shared = ephemeral_secret.diffie_hellman(&recipient_pub);
    let mut wrap_key = blake3::derive_key(ENVELOPE_CONTEXT, shared.as_bytes());
    let cipher = XChaCha20Poly1305::new((&wrap_key).into());
    wrap_key.zeroize();

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(&recipient.ed25519_pub);
    aad.extend_from_slice(&recipient.x25519_pub);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: repo_dek,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Crypto("Failed to wrap repository DEK for recipient".into()))?;

    Ok(format!(
        "{}:{}:{}:{}:{}",
        hex::encode(recipient.ed25519_pub),
        hex::encode(recipient.x25519_pub),
        hex::encode(ephemeral_pub.as_bytes()),
        hex::encode(nonce_bytes),
        hex::encode(ciphertext)
    ))
}

pub fn sign_manifest_entries<F>(
    entries: &[String],
    owner_pub: &[u8; 32],
    sign_fn: F,
) -> Result<String, VaultError>
where
    F: FnOnce(&[u8]) -> Result<[u8; 64], VaultError>,
{
    let body = entries.join("\n");

    let mut hasher = blake3::Hasher::new();
    hasher.update(MANIFEST_SIG_CONTEXT.as_bytes());
    hasher.update(owner_pub);
    hasher.update(body.as_bytes());
    let digest = hasher.finalize();

    let sig_bytes = sign_fn(digest.as_bytes())?;
    Ok(format!(
        "{MANIFEST_HEADER}\n# sig:{}:{}\n{}\n",
        hex::encode(owner_pub),
        hex::encode(sig_bytes),
        body
    ))
}

pub fn verify_and_parse_manifest(
    manifest: &str,
    trusted_owner_ed25519: Option<&[u8; 32]>,
) -> Result<(Vec<CollaboratorKeys>, [u8; 32]), VaultError> {
    let mut sig_header: Option<([u8; 32], [u8; 64])> = None;
    let mut entry_lines = Vec::new();
    let mut collaborators = Vec::new();

    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == MANIFEST_HEADER {
            continue;
        }
        if let Some(sig_part) = trimmed.strip_prefix("# sig:") {
            let (pub_hex, sig_hex) = sig_part.split_once(':').ok_or_else(|| {
                VaultError::Crypto("Malformed manifest signature header".into())
            })?;
            let pub_bytes: [u8; 32] = hex::decode(pub_hex)
                .map_err(|_| VaultError::Crypto("Invalid owner pubkey hex in manifest".into()))?
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid owner pubkey length in manifest".into()))?;
            let sig_bytes: [u8; 64] = hex::decode(sig_hex)
                .map_err(|_| VaultError::Crypto("Invalid manifest signature hex".into()))?
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid manifest signature length".into()))?;
            sig_header = Some((pub_bytes, sig_bytes));
            continue;
        }
        if trimmed.starts_with('#') {
            return Err(VaultError::Crypto(
                "Unauthorized or tampered comment line in .vault-recipients".into(),
            ));
        }

        entry_lines.push(trimmed.to_string());
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() == 5 {
            let ed_bytes: [u8; 32] = hex::decode(parts[0])
                .map_err(|_| VaultError::Crypto("Invalid Ed25519 hex in manifest".into()))?
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid Ed25519 length in manifest".into()))?;
            let x_bytes: [u8; 32] = hex::decode(parts[1])
                .map_err(|_| VaultError::Crypto("Invalid X25519 hex in manifest".into()))?
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid X25519 length in manifest".into()))?;
            collaborators.push(CollaboratorKeys {
                ed25519_pub: ed_bytes,
                x25519_pub: x_bytes,
            });
        } else {
            return Err(VaultError::Crypto("Corrupted line in .vault-recipients".into()));
        }
    }

    let (owner_pub, sig_bytes) = sig_header.ok_or_else(|| {
        VaultError::Crypto("Unsigned .vault-recipients manifest rejected".into())
    })?;

    if let Some(expected_owner) = trusted_owner_ed25519
        && &owner_pub != expected_owner
    {
        return Err(VaultError::Crypto(
            "Manifest signer does not match expected vault owner".into(),
        ));
    }

    let verifying_key = VerifyingKey::from_bytes(&owner_pub)
        .map_err(|_| VaultError::Crypto("Invalid owner Ed25519 key in manifest".into()))?;
    let signature = Signature::from_bytes(&sig_bytes);

    let body = entry_lines.join("\n");
    let mut hasher = blake3::Hasher::new();
    hasher.update(MANIFEST_SIG_CONTEXT.as_bytes());
    hasher.update(&owner_pub);
    hasher.update(body.as_bytes());
    let digest = hasher.finalize();

    verifying_key
        .verify(digest.as_bytes(), &signature)
        .map_err(|_| VaultError::Crypto("Manifest signature verification failed: possible tampering".into()))?;

    Ok((collaborators, owner_pub))
}

pub fn unwrap_dek_from_manifest(
    manifest: &str,
    our_secret: &StaticSecret,
    trusted_owner_ed25519: Option<&[u8; 32]>,
) -> Result<([u8; 32], Vec<CollaboratorKeys>), VaultError> {
    let (collaborators, _) = verify_and_parse_manifest(manifest, trusted_owner_ed25519)?;
    let our_pub = PublicKey::from(our_secret);
    let our_pub_bytes = our_pub.to_bytes();
    let our_pub_hex = hex::encode(our_pub_bytes);

    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() == 5 && parts[1] == our_pub_hex {
            let ed_bytes: [u8; 32] = hex::decode(parts[0])
                .map_err(|_| VaultError::Crypto("Invalid Ed25519 hex in manifest".into()))?
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid Ed25519 length in manifest".into()))?;
            let eph_arr: [u8; 32] = hex::decode(parts[2])
                .map_err(|_| VaultError::Crypto("Invalid ephemeral key hex".into()))?
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid ephemeral key length".into()))?;
            let nonce_arr: [u8; 24] = hex::decode(parts[3])
                .map_err(|_| VaultError::Crypto("Invalid nonce hex".into()))?
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid nonce length".into()))?;
            let ct = hex::decode(parts[4])
                .map_err(|_| VaultError::Crypto("Invalid wrapped DEK hex".into()))?;

            let eph_pub = PublicKey::from(eph_arr);
            let shared = our_secret.diffie_hellman(&eph_pub);
            let mut wrap_key = blake3::derive_key(ENVELOPE_CONTEXT, shared.as_bytes());
            let cipher = XChaCha20Poly1305::new((&wrap_key).into());
            wrap_key.zeroize();

            let mut aad = Vec::with_capacity(64);
            aad.extend_from_slice(&ed_bytes);
            aad.extend_from_slice(&our_pub_bytes);

            let plain = cipher
                .decrypt(
                    XNonce::from_slice(&nonce_arr),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::Crypto("Failed to unwrap repository DEK".into()))?;

            let dek: [u8; 32] = plain
                .try_into()
                .map_err(|_| VaultError::Crypto("Unwrapped DEK has invalid length".into()))?;
            return Ok((dek, collaborators));
        }
    }

    Err(VaultError::Crypto(
        "Your collaborator key is not authorized in .vault-recipients".into(),
    ))
}
