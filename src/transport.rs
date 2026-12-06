use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use crate::airlock::typestate::VaultKey;
use crate::crypto::cipher;
use crate::error::VaultError;

pub struct BlindGitTransport<'a> {
    remote_url: String,
    cache_dir: PathBuf,
    master_key: &'a VaultKey,
}

impl<'a> BlindGitTransport<'a> {
    pub fn new(remote_url: &str, master_key: &'a VaultKey) -> Result<Self, VaultError> {
        let home = env::var("HOME")
            .map_err(|_| VaultError::Protocol("HOME environment variable not set".into()))?;
        let url_hash = blake3::hash(remote_url.as_bytes()).to_hex();
        let cache_dir = PathBuf::from(home)
            .join(".cache")
            .join("git-remote-vault")
            .join(&url_hash[..16]);

        Ok(Self {
            remote_url: remote_url.to_string(),
            cache_dir,
            master_key,
        })
    }

    fn clean_git() -> Command {
        let mut cmd = Command::new("git");
        cmd.stdin(Stdio::null());
        for (key, _) in env::vars() {
            if key.starts_with("GIT_") {
                cmd.env_remove(key);
            }
        }
        cmd.env("GIT_TERMINAL_PROMPT", "0");
        cmd
    }

    /// Derives an opaque, deterministic filename prefix from the branch ref using keyed BLAKE3.
    fn ref_to_slug(&self, git_ref: &str) -> Result<String, VaultError> {
        if git_ref.contains("..") || git_ref.contains('\0') {
            return Err(VaultError::Protocol(format!("unsafe ref path: {git_ref}")));
        }
        let mac = blake3::keyed_hash(&self.master_key.0, git_ref.as_bytes()).to_hex();
        Ok(mac[..32].to_string())
    }

    pub fn sync_down(&self) -> Result<(), VaultError> {
        if self.cache_dir.join(".git").exists() {
            let _ = Self::clean_git()
                .current_dir(&self.cache_dir)
                .args(["fetch", "--quiet", "origin", "main"])
                .output();
            let _ = Self::clean_git()
                .current_dir(&self.cache_dir)
                .args(["reset", "--hard", "-q", "origin/main"])
                .output();
        } else {
            fs::create_dir_all(&self.cache_dir)?;
            let clone_out = Self::clean_git()
                .args(["clone", "--quiet", &self.remote_url])
                .arg(&self.cache_dir)
                .output()?;

            if !clone_out.status.success() {
                Self::clean_git()
                    .current_dir(&self.cache_dir)
                    .args(["init", "-q", "-b", "main"])
                    .output()?;
                Self::clean_git()
                    .current_dir(&self.cache_dir)
                    .args(["remote", "add", "origin", &self.remote_url])
                    .output()?;
            }
        }
        Ok(())
    }

    /// Decrypts `.head` pointers to recover `(commit_oid, git_ref)` without exposing branch names remotely.
    pub fn list_refs(&self) -> Result<Vec<(String, String)>, VaultError> {
        let mut refs = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.cache_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(slug) = name.strip_suffix(".head")
                    && let Ok(enc_bytes) = fs::read(entry.path())
                    && let Ok(plain) = cipher::unseal_packfile(
                        &enc_bytes,
                        slug.as_bytes(),
                        &self.master_key.0,
                    )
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

    pub fn read_vault_bundle(&self, git_ref: &str) -> Result<(Vec<u8>, Vec<u8>), VaultError> {
        self.sync_down()?;
        let slug = self.ref_to_slug(git_ref)?;
        let vault_bytes = fs::read(self.cache_dir.join(format!("{slug}.vault")))?;
        let sig_bytes = fs::read(self.cache_dir.join(format!("{slug}.sig")))?;
        Ok((vault_bytes, sig_bytes))
    }

    pub fn push_vault_bundle(
        &self,
        dst_ref: &str,
        ciphertext: &[u8],
        sig_bytes: &[u8],
        commit_oid: &str,
    ) -> Result<(), VaultError> {
        self.sync_down()?;
        let slug = self.ref_to_slug(dst_ref)?;

        let vault_file = format!("{slug}.vault");
        let sig_file = format!("{slug}.sig");
        let head_file = format!("{slug}.head");

        let head_payload = format!("{commit_oid} {dst_ref}");
        let encrypted_head = cipher::seal_packfile(
            head_payload.as_bytes(),
            slug.as_bytes(),
            &self.master_key.0,
        )?;

        fs::write(self.cache_dir.join(&vault_file), ciphertext)?;
        fs::write(self.cache_dir.join(&sig_file), sig_bytes)?;
        fs::write(self.cache_dir.join(&head_file), encrypted_head)?;

        let run_git = |args: &[&str]| -> Result<(), VaultError> {
            let out = Self::clean_git()
                .current_dir(&self.cache_dir)
                .args(args)
                .output()?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(VaultError::Protocol(format!(
                    "blind transport git {:?} failed: {}",
                    args,
                    stderr.trim()
                )));
            }
            Ok(())
        };

        run_git(&["config", "user.email", "vault@zero-knowledge.local"])?;
        run_git(&["config", "user.name", "Sovereign Vault"])?;
        run_git(&["add", &vault_file, &sig_file, &head_file])?;

        let _ = Self::clean_git()
            .current_dir(&self.cache_dir)
            .args(["commit", "-q", "-m", "vault: encrypted snapshot"])
            .output();

        run_git(&["push", "--quiet", "-u", "origin", "main"])?;
        Ok(())
    }
}
