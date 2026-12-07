use std::env;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};
use crate::airlock::typestate::VaultKey;
use crate::crypto::envelope::{format_collaborator_pubkey, CollaboratorKeys};
use crate::error::VaultError;
use crate::hardware::ssh_agent;

const RECOVERY_PREFIX: &str = "vault-recovery-v1:";
const X25519_DERIVE_CONTEXT: &str = "git-remote-vault v2 x25519 identity";

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultIdentity {
    signing_seed: Option<[u8; 32]>,
    ed25519_pub: [u8; 32],
    pub master_key: VaultKey,
}

impl VaultIdentity {
    fn keystore_path() -> Result<PathBuf, VaultError> {
        let home = env::var("HOME")
            .map_err(|_| VaultError::Protocol("HOME environment variable not set".into()))?;
        Ok(PathBuf::from(home)
            .join(".config")
            .join("git-remote-vault")
            .join("identity.key"))
    }

    fn write_keystore_bytes(key_path: &PathBuf, content: &str) -> Result<(), VaultError> {
        if let Some(parent) = key_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(key_path, content)?;

        #[cfg(unix)]
        {
            let mut perms = fs::metadata(key_path)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(key_path, perms)?;
        }
        Ok(())
    }

    pub fn initialize_new() -> Result<Self, VaultError> {
        let key_path = Self::keystore_path()?;
        if key_path.exists() {
            return Self::load();
        }

        let mut signing_seed = [0u8; 32];
        let mut master_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut signing_seed);
        OsRng.fill_bytes(&mut master_bytes);

        let ed25519_pub = SigningKey::from_bytes(&signing_seed)
            .verifying_key()
            .to_bytes();

        let mut hex_blob = String::with_capacity(128);
        hex_blob.push_str(&hex::encode(signing_seed));
        hex_blob.push_str(&hex::encode(master_bytes));

        Self::write_keystore_bytes(&key_path, &hex_blob)?;
        hex_blob.zeroize();

        Ok(Self {
            signing_seed: Some(signing_seed),
            ed25519_pub,
            master_key: VaultKey(master_bytes),
        })
    }

    pub fn initialize_from_ssh_agent() -> Result<Self, VaultError> {
        let key_path = Self::keystore_path()?;
        if key_path.exists() {
            return Self::load();
        }

        let keys = ssh_agent::list_ed25519_keys()?;
        let selected = keys.first().ok_or_else(|| {
            VaultError::Crypto(
                "No Ed25519 or FIDO2 sk-ssh-ed25519 keys loaded in ssh-agent (run ssh-add first)".into(),
            )
        })?;

        let mut master_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut master_bytes);

        let mut agent_record = format!(
            "agent:{}:{}",
            hex::encode(selected.pubkey_bytes),
            hex::encode(master_bytes)
        );
        Self::write_keystore_bytes(&key_path, &agent_record)?;
        agent_record.zeroize();

        Ok(Self {
            signing_seed: None,
            ed25519_pub: selected.pubkey_bytes,
            master_key: VaultKey(master_bytes),
        })
    }

    pub fn load() -> Result<Self, VaultError> {
        let key_path = Self::keystore_path()?;
        if !key_path.exists() {
            return Err(VaultError::Crypto(
                "No vault identity found. Run `git-remote-vault init` first.".into(),
            ));
        }

        let mut raw = fs::read_to_string(&key_path)?;
        let trimmed = raw.trim();

        if let Some(rest) = trimmed.strip_prefix("agent:") {
            let (ed_hex, master_hex) = rest.split_once(':').ok_or_else(|| {
                VaultError::Crypto("Corrupted ssh-agent identity.key format".into())
            })?;
            let ed25519_pub: [u8; 32] = hex::decode(ed_hex)
                .map_err(|_| VaultError::Crypto("Invalid Ed25519 hex in identity.key".into()))?
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid Ed25519 length in identity.key".into()))?;
            let master_bytes: [u8; 32] = hex::decode(master_hex)
                .map_err(|_| VaultError::Crypto("Invalid master key hex in identity.key".into()))?
                .try_into()
                .map_err(|_| VaultError::Crypto("Invalid master key length in identity.key".into()))?;
            raw.zeroize();
            return Ok(Self {
                signing_seed: None,
                ed25519_pub,
                master_key: VaultKey(master_bytes),
            });
        }

        let mut bytes = hex::decode(trimmed)
            .map_err(|_| VaultError::Crypto("Corrupted identity.key hex".into()))?;
        raw.zeroize();

        if bytes.len() != 64 {
            bytes.zeroize();
            return Err(VaultError::Crypto("Invalid identity.key length".into()));
        }

        let mut signing_seed = [0u8; 32];
        let mut master_bytes = [0u8; 32];
        signing_seed.copy_from_slice(&bytes[..32]);
        master_bytes.copy_from_slice(&bytes[32..64]);
        bytes.zeroize();

        let ed25519_pub = SigningKey::from_bytes(&signing_seed)
            .verifying_key()
            .to_bytes();

        Ok(Self {
            signing_seed: Some(signing_seed),
            ed25519_pub,
            master_key: VaultKey(master_bytes),
        })
    }

    pub fn export_recovery_code(&self) -> Result<String, VaultError> {
        let seed = self.signing_seed.as_ref().ok_or_else(|| {
            VaultError::Crypto(
                "Hardware/ssh-agent backed identities cannot export a software signing seed".into(),
            )
        })?;
        let mut payload = [0u8; 68];
        payload[..32].copy_from_slice(seed);
        payload[32..64].copy_from_slice(&self.master_key.0);

        let checksum = blake3::hash(&payload[..64]);
        payload[64..68].copy_from_slice(&checksum.as_bytes()[..4]);

        let code = format!("{RECOVERY_PREFIX}{}", hex::encode(payload));
        payload.zeroize();
        Ok(code)
    }

    pub fn restore_from_code(code: &str) -> Result<Self, VaultError> {
        let trimmed = code.trim();
        let hex_part = trimmed.strip_prefix(RECOVERY_PREFIX).ok_or_else(|| {
            VaultError::Crypto("Invalid recovery code prefix (expected vault-recovery-v1:)".into())
        })?;

        let mut decoded = hex::decode(hex_part)
            .map_err(|_| VaultError::Crypto("Invalid hex characters in recovery code".into()))?;

        if decoded.len() != 68 {
            decoded.zeroize();
            return Err(VaultError::Crypto("Recovery code must be 68 bytes (136 hex chars)".into()));
        }

        let expected_checksum = blake3::hash(&decoded[..64]);
        if decoded[64..68] != expected_checksum.as_bytes()[..4] {
            decoded.zeroize();
            return Err(VaultError::Crypto(
                "Recovery code BLAKE3 checksum mismatch: verify your backup transcription".into(),
            ));
        }

        let mut signing_seed = [0u8; 32];
        let mut master_bytes = [0u8; 32];
        signing_seed.copy_from_slice(&decoded[..32]);
        master_bytes.copy_from_slice(&decoded[32..64]);
        decoded.zeroize();

        let ed25519_pub = SigningKey::from_bytes(&signing_seed)
            .verifying_key()
            .to_bytes();

        let key_path = Self::keystore_path()?;
        let mut hex_blob = String::with_capacity(128);
        hex_blob.push_str(&hex::encode(signing_seed));
        hex_blob.push_str(&hex::encode(master_bytes));

        Self::write_keystore_bytes(&key_path, &hex_blob)?;
        hex_blob.zeroize();

        Ok(Self {
            signing_seed: Some(signing_seed),
            ed25519_pub,
            master_key: VaultKey(master_bytes),
        })
    }

    #[must_use]
    pub fn is_hardware_backed(&self) -> bool {
        self.signing_seed.is_none()
    }

    #[must_use]
    pub fn ed25519_pubkey_bytes(&self) -> [u8; 32] {
        self.ed25519_pub
    }

    #[must_use]
    pub fn did(&self) -> String {
        format!("did:key:ed25519:{}", hex::encode(self.ed25519_pub))
    }

    #[must_use]
    pub fn x25519_secret(&self) -> X25519StaticSecret {
        let mut derived = blake3::derive_key(X25519_DERIVE_CONTEXT, &self.master_key.0);
        let secret = X25519StaticSecret::from(derived);
        derived.zeroize();
        secret
    }

    #[must_use]
    pub fn collaborator_keys(&self) -> CollaboratorKeys {
        let x_pub = X25519PublicKey::from(&self.x25519_secret());
        CollaboratorKeys {
            ed25519_pub: self.ed25519_pub,
            x25519_pub: x_pub.to_bytes(),
        }
    }

    #[must_use]
    pub fn recipient_pubkey(&self) -> String {
        let keys = self.collaborator_keys();
        format_collaborator_pubkey(&keys.ed25519_pub, &keys.x25519_pub)
    }

    pub fn sign_raw_message(&self, msg: &[u8]) -> Result<[u8; 64], VaultError> {
        if let Some(seed) = &self.signing_seed {
            let signing_key = SigningKey::from_bytes(seed);
            Ok(signing_key.sign(msg).to_bytes())
        } else {
            ssh_agent::sign_with_agent(&self.ed25519_pub, msg)
        }
    }

    pub fn sign_packfile(&self, raw_packfile: &[u8]) -> Result<Vec<u8>, VaultError> {
        let digest = blake3::hash(raw_packfile);
        let sig_bytes = self.sign_raw_message(digest.as_bytes())?;

        let mut bundle = Vec::with_capacity(96);
        bundle.extend_from_slice(&self.ed25519_pub);
        bundle.extend_from_slice(&sig_bytes);
        Ok(bundle)
    }

    pub fn verify_packfile(
        &self,
        raw_packfile: &[u8],
        sig_bundle: &[u8],
        authorized_signers: &[[u8; 32]],
    ) -> Result<(), VaultError> {
        if sig_bundle.len() != 96 {
            return Err(VaultError::Crypto("Invalid signature bundle length".into()));
        }
        let pub_arr: [u8; 32] = sig_bundle[..32]
            .try_into()
            .map_err(|_| VaultError::Crypto("Invalid signer public key slice".into()))?;
        let sig_arr: [u8; 64] = sig_bundle[32..96]
            .try_into()
            .map_err(|_| VaultError::Crypto("Invalid signature slice".into()))?;

        if !authorized_signers.contains(&pub_arr) {
            return Err(VaultError::Crypto(format!(
                "Unauthorized packfile signer did:key:ed25519:{}",
                hex::encode(pub_arr)
            )));
        }

        let verifying_key = VerifyingKey::from_bytes(&pub_arr)
            .map_err(|_| VaultError::Crypto("Invalid Ed25519 signer public key".into()))?;
        let signature = Signature::from_bytes(&sig_arr);
        let digest = blake3::hash(raw_packfile);

        verifying_key
            .verify(digest.as_bytes(), &signature)
            .map_err(|_| VaultError::Crypto("Ed25519 packfile signature verification failed".into()))
    }
}
