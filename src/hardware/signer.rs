use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};
use crate::airlock::typestate::VaultKey;
use crate::crypto::envelope::format_recipient_pubkey;
use crate::error::VaultError;

const X25519_DERIVE_CONTEXT: &str = "git-remote-vault v2 x25519 static secret";

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultIdentity {
    signing_seed: [u8; 32],
    pub master_key: VaultKey,
}

impl VaultIdentity {
    fn key_file_path() -> Result<PathBuf, VaultError> {
        let home = std::env::var("HOME")
            .map_err(|_| VaultError::Crypto("HOME environment variable not set".into()))?;
        Ok(PathBuf::from(home)
            .join(".config")
            .join("git-remote-vault")
            .join("identity.key"))
    }

    fn write_keystore(signing_seed: &[u8; 32], master_bytes: &[u8; 32]) -> Result<(), VaultError> {
        let path = Self::key_file_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut hex_blob = format!(
            "{}{}\n",
            hex::encode(signing_seed),
            hex::encode(master_bytes)
        );

        fs::write(&path, &hex_blob)?;
        hex_blob.zeroize();

        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(&path, perms)?;
        Ok(())
    }

    pub fn initialize_new() -> Result<Self, VaultError> {
        let mut signing_seed = [0u8; 32];
        let mut master_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut signing_seed);
        OsRng.fill_bytes(&mut master_bytes);

        Self::write_keystore(&signing_seed, &master_bytes)?;

        Ok(Self {
            signing_seed,
            master_key: VaultKey(master_bytes),
        })
    }

    pub fn load() -> Result<Self, VaultError> {
        let path = Self::key_file_path()?;
        let mut raw = fs::read_to_string(&path).map_err(|_| {
            VaultError::Crypto(
                "Vault identity not found. Run `git-remote-vault init` first.".into(),
            )
        })?;

        let trimmed = raw.trim();
        if trimmed.len() != 128 {
            raw.zeroize();
            return Err(VaultError::Crypto("Corrupted identity.key length".into()));
        }

        let (seed_hex, master_hex) = trimmed.split_at(64);
        let seed_vec = hex::decode(seed_hex)
            .map_err(|_| VaultError::Crypto("Invalid hex in signing seed".into()))?;
        let master_vec = hex::decode(master_hex)
            .map_err(|_| VaultError::Crypto("Invalid hex in master key".into()))?;
        raw.zeroize();

        let mut signing_seed = [0u8; 32];
        let mut master_bytes = [0u8; 32];
        signing_seed.copy_from_slice(&seed_vec);
        master_bytes.copy_from_slice(&master_vec);

        Ok(Self {
            signing_seed,
            master_key: VaultKey(master_bytes),
        })
    }

    #[must_use]
    pub fn export_recovery_code(&self) -> String {
        let mut combined = [0u8; 68];
        combined[..32].copy_from_slice(&self.signing_seed);
        combined[32..64].copy_from_slice(&self.master_key.0);

        let checksum = blake3::hash(&combined[..64]);
        combined[64..68].copy_from_slice(&checksum.as_bytes()[..4]);

        let encoded = hex::encode_upper(combined);
        combined.zeroize();

        encoded
            .as_bytes()
            .chunks(8)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect::<Vec<_>>()
            .join("-")
    }

    pub fn restore_from_code(recovery_code: &str) -> Result<Self, VaultError> {
        let mut cleaned: String = recovery_code
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();

        let mut decoded = hex::decode(&cleaned)
            .map_err(|_| VaultError::Crypto("Recovery code contains invalid hex characters".into()))?;
        cleaned.zeroize();

        if decoded.len() != 68 {
            decoded.zeroize();
            return Err(VaultError::Crypto(
                "Invalid recovery code length (expected 136 hex characters)".into(),
            ));
        }

        let expected_checksum = blake3::hash(&decoded[..64]);
        if decoded[64..68] != expected_checksum.as_bytes()[..4] {
            decoded.zeroize();
            return Err(VaultError::Crypto(
                "Recovery code checksum mismatch: check for typos".into(),
            ));
        }

        let mut signing_seed = [0u8; 32];
        let mut master_bytes = [0u8; 32];
        signing_seed.copy_from_slice(&decoded[..32]);
        master_bytes.copy_from_slice(&decoded[32..64]);
        decoded.zeroize();

        Self::write_keystore(&signing_seed, &master_bytes)?;

        Ok(Self {
            signing_seed,
            master_key: VaultKey(master_bytes),
        })
    }

    #[must_use]
    pub fn did(&self) -> String {
        let signing_key = SigningKey::from_bytes(&self.signing_seed);
        let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
        format!("did:key:ed25519:{pub_hex}")
    }

    #[must_use]
    pub fn x25519_secret(&self) -> X25519StaticSecret {
        let mut derived = blake3::derive_key(X25519_DERIVE_CONTEXT, &self.signing_seed);
        let secret = X25519StaticSecret::from(derived);
        derived.zeroize();
        secret
    }

    #[must_use]
    pub fn x25519_pubkey_bytes(&self) -> [u8; 32] {
        let secret = self.x25519_secret();
        X25519PublicKey::from(&secret).to_bytes()
    }

    #[must_use]
    pub fn recipient_pubkey(&self) -> String {
        format_recipient_pubkey(&self.x25519_pubkey_bytes())
    }

    pub fn sign_packfile(&self, pack_bytes: &[u8]) -> Result<Vec<u8>, VaultError> {
        let digest = blake3::hash(pack_bytes);
        let signing_key = SigningKey::from_bytes(&self.signing_seed);
        let verifying_key = signing_key.verifying_key();
        let signature: Signature = signing_key.sign(digest.as_bytes());

        let mut bundle = Vec::with_capacity(96);
        bundle.extend_from_slice(verifying_key.as_bytes());
        bundle.extend_from_slice(&signature.to_bytes());
        Ok(bundle)
    }

    pub fn verify_packfile(&self, pack_bytes: &[u8], sig_bytes: &[u8]) -> Result<(), VaultError> {
        let digest = blake3::hash(pack_bytes);

        if sig_bytes.len() == 96 {
            let pub_arr: [u8; 32] = sig_bytes[..32]
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid signer public key length".into()))?;
            let sig_arr: [u8; 64] = sig_bytes[32..96]
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid signature length".into()))?;

            let verifying_key = VerifyingKey::from_bytes(&pub_arr)
                .map_err(|_| VaultError::Crypto("Invalid Ed25519 signer public key".into()))?;
            let signature = Signature::from_bytes(&sig_arr);

            return verifying_key
                .verify(digest.as_bytes(), &signature)
                .map_err(|_| VaultError::Crypto("Ed25519 collaborator signature verification failed!".into()));
        }

        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| VaultError::Crypto("Invalid signature length".into()))?;
        let signature = Signature::from_bytes(&sig_array);

        let signing_key = SigningKey::from_bytes(&self.signing_seed);
        let verifying_key: VerifyingKey = signing_key.verifying_key();

        verifying_key
            .verify(digest.as_bytes(), &signature)
            .map_err(|_| VaultError::Crypto("Ed25519 DID signature verification failed!".into()))
    }
}
