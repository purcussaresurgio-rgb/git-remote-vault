use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroize;
use crate::airlock::typestate::VaultKey;
use crate::crypto::{
    cipher,
    envelope::{self, CollaboratorKeys},
};
use crate::error::VaultError;
use crate::hardware::signer::VaultIdentity;

const RECIPIENTS_FILE: &str = ".vault-recipients";
const REF_SLUG_CONTEXT: &str = "git-remote-vault v2 ref slug";

pub struct BlindGitTransport {
    remote_url: String,
    cache_dir: PathBuf,
    repo_key: VaultKey,
    authorized_signers: Vec<[u8; 32]>,
    has_manifest: bool,
}

impl BlindGitTransport {
    pub fn new(remote_url: &str, identity: &VaultIdentity) -> Result<Self, VaultError> {
        let home = env::var("HOME")
            .map_err(|_| VaultError::Protocol("HOME environment variable not set".into()))?;
        let url_hash = blake3::hash(remote_url.as_bytes()).to_hex();
        let cache_dir = PathBuf::from(home)
            .join(".cache")
            .join("git-remote-vault")
            .join(&url_hash[..16]);

        let mut transport = Self {
            remote_url: remote_url.to_string(),
            cache_dir,
            repo_key: VaultKey(identity.master_key.0),
            authorized_signers: vec![identity.ed25519_pubkey_bytes()],
            has_manifest: false,
        };

        transport.sync_down()?;
        let manifest_path = transport.cache_dir.join(RECIPIENTS_FILE);
        if manifest_path.exists() {
            let manifest = fs::read_to_string(&manifest_path)?;
            let owner_pin_path = transport.cache_dir.join(".git").join("vault-owner-pub");
            let pinned_owner: Option<[u8; 32]> = if owner_pin_path.exists() {
                let hex_str = fs::read_to_string(&owner_pin_path)?;
                let decoded: [u8; 32] = hex::decode(hex_str.trim())
                    .map_err(|_| VaultError::Crypto("Corrupted pinned owner key".into()))?
                    .try_into()
                    .map_err(|_| VaultError::Crypto("Invalid pinned owner key length".into()))?;
                Some(decoded)
            } else {
                None
            };

            let (_, signer_pub) =
                envelope::verify_and_parse_manifest(&manifest, pinned_owner.as_ref())?;
            if pinned_owner.is_none() {
                let _ = fs::write(&owner_pin_path, hex::encode(signer_pub));
            }

            let our_secret = identity.x25519_secret();
            let (dek, collaborators) = envelope::unwrap_dek_from_manifest(
                &manifest,
                &our_secret,
                Some(&signer_pub),
            )?;
            transport.repo_key = VaultKey(dek);
            transport.authorized_signers = collaborators.iter().map(|c| c.ed25519_pub).collect();
            transport.has_manifest = true;
        }

        Ok(transport)
    }

    #[must_use]
    pub fn repo_key(&self) -> &VaultKey {
        &self.repo_key
    }

    #[must_use]
    pub fn authorized_signers(&self) -> &[[u8; 32]] {
        &self.authorized_signers
    }

    fn ref_to_slug_with_key(key: &[u8; 32], git_ref: &str) -> Result<String, VaultError> {
        let trimmed = git_ref.trim();
        if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains("..") {
            return Err(VaultError::Protocol(format!("invalid ref name: {git_ref}")));
        }
        let derived = blake3::derive_key(REF_SLUG_CONTEXT, key);
        let mac = blake3::keyed_hash(&derived, trimmed.as_bytes()).to_hex();
        Ok(mac[..32].to_string())
    }

    fn ref_to_slug(&self, git_ref: &str) -> Result<String, VaultError> {
        Self::ref_to_slug_with_key(&self.repo_key.0, git_ref)
    }

    fn clean_git() -> Command {
        let mut cmd = Command::new("git");
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_QUARANTINE_PATH",
        ] {
            cmd.env_remove(var);
        }
        cmd
    }

    pub fn sync_down(&self) -> Result<(), VaultError> {
        if !self.cache_dir.join(".git").exists() {
            fs::create_dir_all(&self.cache_dir)?;
            let clone = Self::clean_git()
                .args(["clone", "--quiet", &self.remote_url])
                .arg(&self.cache_dir)
                .output()?;
            if !clone.status.success() {
                Self::clean_git()
                    .current_dir(&self.cache_dir)
                    .args(["init", "-q", "-b", "main"])
                    .output()?;
                Self::clean_git()
                    .current_dir(&self.cache_dir)
                    .args(["remote", "add", "origin", &self.remote_url])
                    .output()?;
            }
        } else {
            let fetch = Self::clean_git()
                .current_dir(&self.cache_dir)
                .args(["fetch", "--quiet", "origin"])
                .output()?;
            if fetch.status.success() {
                let _ = Self::clean_git()
                    .current_dir(&self.cache_dir)
                    .args(["reset", "--hard", "-q", "FETCH_HEAD"])
                    .output();
            }
        }
        Ok(())
    }

    fn list_refs_with_key(&self, key: &[u8; 32]) -> Result<Vec<(String, String)>, VaultError> {
        let mut refs = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.cache_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(slug) = name.strip_suffix(".head")
                    && let Ok(enc_bytes) = fs::read(entry.path())
                    && let Ok(plain) = cipher::unseal_packfile(&enc_bytes, slug.as_bytes(), key)
                    && let Ok(text) = String::from_utf8(plain)
                    && let Some((oid, git_ref)) = text.trim().split_once(' ')
                {
                    refs.push((oid.to_string(), git_ref.to_string()));
                }
            }
        }
        refs.sort();
        Ok(refs)
    }

    pub fn list_refs(&self) -> Result<Vec<(String, String)>, VaultError> {
        self.list_refs_with_key(&self.repo_key.0)
    }

    pub fn read_vault_bundle(&self, git_ref: &str) -> Result<(Vec<u8>, Vec<u8>), VaultError> {
        let slug = self.ref_to_slug(git_ref)?;
        let vault_bytes = fs::read(self.cache_dir.join(format!("{slug}.vault")))?;
        let sig_bytes = fs::read(self.cache_dir.join(format!("{slug}.sig")))?;
        Ok((vault_bytes, sig_bytes))
    }

    fn write_signed_manifest(
        &self,
        identity: &VaultIdentity,
        collaborators: &[CollaboratorKeys],
        dek: &[u8; 32],
    ) -> Result<(), VaultError> {
        let mut entries = Vec::with_capacity(collaborators.len());
        for collab in collaborators {
            entries.push(envelope::wrap_dek_for_recipient(dek, collab)?);
        }
        let manifest_body = envelope::sign_manifest_entries(
            &entries,
            &identity.ed25519_pubkey_bytes(),

            |digest| identity.sign_raw_message(digest),
        )?;
        fs::write(self.cache_dir.join(RECIPIENTS_FILE), manifest_body)?;
        Ok(())
    }

    fn reencrypt_all_refs(
        &self,
        old_key: &[u8; 32],
        new_key: &[u8; 32],
    ) -> Result<(Vec<String>, Vec<String>), VaultError> {
        let active_refs = self.list_refs_with_key(old_key)?;
        let mut old_files = Vec::new();
        let mut new_files = Vec::new();

        for (oid, git_ref) in active_refs {
            let old_slug = Self::ref_to_slug_with_key(old_key, &git_ref)?;
            let old_vault_name = format!("{old_slug}.vault");
            let old_sig_name = format!("{old_slug}.sig");
            let old_head_name = format!("{old_slug}.head");

            let enc_vault = fs::read(self.cache_dir.join(&old_vault_name))?;
            let sig_bytes = fs::read(self.cache_dir.join(&old_sig_name))?;

            let raw_pack = cipher::unseal_packfile(&enc_vault, &sig_bytes, old_key)?;
            let new_vault = cipher::seal_packfile(&raw_pack, &sig_bytes, new_key)?;

            let new_slug = Self::ref_to_slug_with_key(new_key, &git_ref)?;
            let new_vault_name = format!("{new_slug}.vault");
            let new_sig_name = format!("{new_slug}.sig");
            let new_head_name = format!("{new_slug}.head");

            let head_plain = format!("{oid} {git_ref}\n");
            let new_head_enc =
                cipher::seal_packfile(head_plain.as_bytes(), new_slug.as_bytes(), new_key)?;

            fs::write(self.cache_dir.join(&new_vault_name), &new_vault)?;
            fs::write(self.cache_dir.join(&new_sig_name), &sig_bytes)?;
            fs::write(self.cache_dir.join(&new_head_name), &new_head_enc)?;

            if old_slug != new_slug {
                old_files.push(old_vault_name);
                old_files.push(old_sig_name);
                old_files.push(old_head_name);
            }
            new_files.push(new_vault_name);
            new_files.push(new_sig_name);
            new_files.push(new_head_name);
        }

        Ok((new_files, old_files))
    }

    pub fn ensure_manifest(&mut self, identity: &VaultIdentity) -> Result<Option<String>, VaultError> {
        let manifest_path = self.cache_dir.join(RECIPIENTS_FILE);
        if !self.has_manifest && !manifest_path.exists() {
            let mut random_dek = [0u8; 32];
            OsRng.fill_bytes(&mut random_dek);
            let owner_keys = identity.collaborator_keys();
            self.write_signed_manifest(identity, &[owner_keys], &random_dek)?;
            self.repo_key = VaultKey(random_dek);
            self.authorized_signers = vec![owner_keys.ed25519_pub];
            self.has_manifest = true;
            random_dek.zeroize();
            return Ok(Some(RECIPIENTS_FILE.to_string()));
        }
        Ok(None)
    }

    pub fn stage_vault_bundle(
        &mut self,
        identity: &VaultIdentity,
        git_ref: &str,
        head_oid: &str,
        ciphertext: &[u8],
        sig_bytes: &[u8],
    ) -> Result<Vec<String>, VaultError> {
        let mut staged = Vec::new();
        if let Some(manifest_file) = self.ensure_manifest(identity)? {
            staged.push(manifest_file);
        }
        let slug = self.ref_to_slug(git_ref)?;
        let vault_file = format!("{slug}.vault");
        let sig_file = format!("{slug}.sig");
        let head_file = format!("{slug}.head");

        let head_plain = format!("{head_oid} {git_ref}\n");
        let head_enc =
            cipher::seal_packfile(head_plain.as_bytes(), slug.as_bytes(), &self.repo_key.0)?;

        fs::write(self.cache_dir.join(&vault_file), ciphertext)?;
        fs::write(self.cache_dir.join(&sig_file), sig_bytes)?;
        fs::write(self.cache_dir.join(&head_file), head_enc)?;

        staged.push(vault_file);
        staged.push(sig_file);
        staged.push(head_file);
        Ok(staged)
    }

    pub fn stage_delete_ref(&self, git_ref: &str) -> Result<Vec<String>, VaultError> {
        let slug = self.ref_to_slug(git_ref)?;
        Ok(vec![
            format!("{slug}.vault"),
            format!("{slug}.sig"),
            format!("{slug}.head"),
        ])
    }

    pub fn flush_staged_changes(
        &self,
        added_files: &[String],
        removed_files: &[String],
        commit_message: &str,
    ) -> Result<(), VaultError> {
        if added_files.is_empty() && removed_files.is_empty() {
            return Ok(());
        }

        let _ = Self::clean_git()
            .current_dir(&self.cache_dir)
            .args(["config", "user.email", "vault@sovereign.local"])
            .output();
        let _ = Self::clean_git()
            .current_dir(&self.cache_dir)
            .args(["config", "user.name", "Sovereign Vault"])
            .output();

        for file in removed_files {
            let path = self.cache_dir.join(file);
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
            let _ = Self::clean_git()
                .current_dir(&self.cache_dir)
                .args(["rm", "--cached", "--ignore-unmatch", "-q", file])
                .output();
        }

        if !added_files.is_empty() {
            let mut add_args = vec!["add"];
            for file in added_files {
                add_args.push(file.as_str());
            }
            let add_out = Self::clean_git()
                .current_dir(&self.cache_dir)
                .args(&add_args)
                .output()?;
            if !add_out.status.success() {
                return Err(VaultError::Protocol(
                    String::from_utf8_lossy(&add_out.stderr).into_owned(),
                ));
            }
        }

        let commit_out = Self::clean_git()
            .current_dir(&self.cache_dir)
            .args(["commit", "--allow-empty", "-q", "-m", commit_message])
            .output()?;
        if !commit_out.status.success() {
            return Err(VaultError::Protocol(
                String::from_utf8_lossy(&commit_out.stderr).into_owned(),
            ));
        }

        let push_out = Self::clean_git()
            .current_dir(&self.cache_dir)
            .args(["push", "--quiet", "origin", "HEAD:main"])
            .output()?;
        if !push_out.status.success() {
            return Err(VaultError::Protocol(
                String::from_utf8_lossy(&push_out.stderr).into_owned(),
            ));
        }

        Ok(())
    }

    pub fn share_with_recipient(
        &mut self,
        identity: &VaultIdentity,
        collaborator_pubkey_str: &str,
    ) -> Result<usize, VaultError> {
        let new_collab = envelope::parse_collaborator_pubkey(collaborator_pubkey_str)?;
        if new_collab.ed25519_pub == [0u8; 32] {
            return Err(VaultError::Crypto(
                "Collaborator must provide a vault:v3:<ed25519>:<x25519> key".into(),
            ));
        }

        self.ensure_manifest(identity)?;
        let manifest_path = self.cache_dir.join(RECIPIENTS_FILE);

        let manifest = fs::read_to_string(&manifest_path)?;
        let owner_pub = identity.ed25519_pubkey_bytes();
        let (mut existing_collabs, _) =
            envelope::verify_and_parse_manifest(&manifest, Some(&owner_pub))?;

        if !existing_collabs.contains(&new_collab) {
            existing_collabs.push(new_collab);
        }

        self.write_signed_manifest(identity, &existing_collabs, &self.repo_key.0)?;
        self.authorized_signers = existing_collabs.iter().map(|c| c.ed25519_pub).collect();
        self.flush_staged_changes(
            &[RECIPIENTS_FILE.to_string()],
            &[],
            "vault: authorize collaborator key",
        )?;

        Ok(existing_collabs.len())
    }

    pub fn revoke_recipient(
        &mut self,
        identity: &VaultIdentity,
        target_pubkey_str: &str,
    ) -> Result<usize, VaultError> {
        let target_keys = envelope::parse_collaborator_pubkey(target_pubkey_str)?;

        self.sync_down()?;
        let manifest_path = self.cache_dir.join(RECIPIENTS_FILE);
        if !manifest_path.exists() {
            return Err(VaultError::Crypto("No .vault-recipients manifest found".into()));
        }

        let manifest = fs::read_to_string(&manifest_path)?;
        let owner_pub = identity.ed25519_pubkey_bytes();
        let (mut existing_collabs, _) =
            envelope::verify_and_parse_manifest(&manifest, Some(&owner_pub))?;

        let before = existing_collabs.len();
        existing_collabs.retain(|c| c.x25519_pub != target_keys.x25519_pub);
        if existing_collabs.len() == before {
            return Err(VaultError::Crypto(
                "Target collaborator key not found in .vault-recipients".into(),
            ));
        }
        if existing_collabs.is_empty() {
            return Err(VaultError::Crypto(
                "Cannot revoke the last remaining recipient".into(),
            ));
        }

        let mut new_dek = [0u8; 32];
        OsRng.fill_bytes(&mut new_dek);

        let (mut new_files, old_files) =
            self.reencrypt_all_refs(&self.repo_key.0, &new_dek)?;
        self.write_signed_manifest(identity, &existing_collabs, &new_dek)?;
        new_files.push(RECIPIENTS_FILE.to_string());

        self.flush_staged_changes(
            &new_files,
            &old_files,
            "vault: revoke collaborator & rotate repository DEK",
        )?;

        self.repo_key = VaultKey(new_dek);
        self.authorized_signers = existing_collabs.iter().map(|c| c.ed25519_pub).collect();
        new_dek.zeroize();

        Ok(existing_collabs.len())
    }
}
