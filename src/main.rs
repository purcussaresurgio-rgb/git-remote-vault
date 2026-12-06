mod airlock;
mod crypto;
mod error;
mod git_pack;
mod hardware;
mod transport;

use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use airlock::scanner::SecretScanner;
use airlock::typestate::Packfile;
use error::VaultError;
use hardware::signer::VaultIdentity;
use transport::BlindGitTransport;
use zeroize::Zeroize;

fn run_doctor() -> Result<(), VaultError> {
    println!("=== git-remote-vault system diagnostics ===");

    let home = env::var("HOME")
        .map_err(|_| VaultError::Protocol("HOME environment variable not set".into()))?;
    let key_path = PathBuf::from(&home)
        .join(".config")
        .join("git-remote-vault")
        .join("identity.key");

    match VaultIdentity::load() {
        Ok(id) => {
            println!("[OK] Identity loaded: {}", id.did());
            #[cfg(unix)]
            if let Ok(meta) = fs::metadata(&key_path) {
                let mode = meta.permissions().mode() & 0o777;
                if mode == 0o600 {
                    println!("[OK] Keystore permissions: 0600 ({})", key_path.display());
                } else {
                    println!(
                        "[WARN] Keystore permissions are {:04o}; run: chmod 600 {}",
                        mode,
                        key_path.display()
                    );
                }
            }
        }
        Err(_) => {
            println!("[MISSING] No identity found. Run: git-remote-vault init");
        }
    }

    let path_var = env::var("PATH").unwrap_or_default();
    let local_bin = format!("{home}/.local/bin");
    if path_var.split(':').any(|p| p == local_bin) {
        println!("[OK] {local_bin} is in PATH");
    } else {
        println!("[WARN] {local_bin} is not in PATH (git may not find git-remote-vault)");
    }

    match Command::new("git").arg("--version").output() {
        Ok(out) if out.status.success() => {
            println!("[OK] {}", String::from_utf8_lossy(&out.stdout).trim());
        }
        _ => println!("[ERROR] git executable not found in PATH"),
    }

    Ok(())
}

fn print_help() {
    println!("git-remote-vault — Zero-knowledge, typestate-enforced Git remote helper");
    println!("\nUSAGE:");
    println!("  git-remote-vault init              Generate a new Ed25519 DID & XChaCha20 master key");
    println!("  git-remote-vault pubkey            Display your shareable X25519 collaborator public key");
    println!("  git-remote-vault share <URL> <KEY> Authorize a collaborator X25519 key on a vault");
    println!("  git-remote-vault revoke <URL> <KEY> Revoke a collaborator and rotate the repository DEK");
    println!("  git-remote-vault policy-init       Generate a starter .vaultpolicy airlock rule file");
    println!("  git-remote-vault backup            Export BLAKE3-checksummed offline recovery code");
    println!("  git-remote-vault restore <CODE>    Restore identity from an offline recovery code");
    println!("  git-remote-vault doctor            Verify keystore, permissions, and PATH setup");
    println!("\nGIT REMOTE USAGE:");
    println!("  git remote add vault vault::git@github.com:<user>/<repo>.git");
    println!("  git push -u vault main");
    println!("  git clone vault::git@github.com:<user>/<repo>.git");
}

fn run_remote_helper(remote_url: &str) -> Result<(), VaultError> {
    let identity = VaultIdentity::load()?;
    let transport = BlindGitTransport::new(remote_url, &identity)?;
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let repo_root = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
        .unwrap_or_else(|| PathBuf::from("."));
    let scanner = SecretScanner::load_from_dir(&repo_root)?;

    for line_result in stdin.lock().lines() {
        let line = line_result?;
        let trimmed = line.trim();

        if trimmed.is_empty() {
            break;
        }

        match trimmed {
            "capabilities" => {
                writeln!(stdout, "push")?;
                writeln!(stdout, "fetch")?;
                writeln!(stdout, "option")?;
                writeln!(stdout)?;
                stdout.flush()?;
            }
            cmd if cmd.starts_with("option ") => {
                writeln!(stdout, "ok")?;
                stdout.flush()?;
            }
            cmd if cmd.starts_with("list") => {
                transport.sync_down()?;
                let refs = transport.list_refs()?;
                for (oid, git_ref) in &refs {
                    writeln!(stdout, "{oid} {git_ref}")?;
                }
                if refs.iter().any(|(_, r)| r == "refs/heads/main") {
                    writeln!(stdout, "@refs/heads/main HEAD")?;
                } else if let Some((_, first_ref)) = refs.first() {
                    writeln!(stdout, "@{first_ref} HEAD")?;
                }
                writeln!(stdout)?;
                stdout.flush()?;
            }
            cmd if cmd.starts_with("push ") => {
                let parts: Vec<&str> = cmd.split(':').collect();
                let src_ref = parts
                    .first()
                    .copied()
                    .unwrap_or("HEAD")
                    .trim_start_matches("push ");
                let dst_ref = parts.get(1).copied().unwrap_or("refs/heads/main");

                let rev_out = Command::new("git").args(["rev-parse", src_ref]).output()?;
                let commit_oid = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();

                let mut plaintext_objects = git_pack::extract_uncompressed_objects(src_ref)?;
                let raw_pack = git_pack::create_packfile(src_ref)?;
                let sig_bytes = identity.sign_packfile(&raw_pack)?;

                let raw = Packfile::ingest(raw_pack);
                let scan_res = raw.scan(&scanner, &plaintext_objects);
                plaintext_objects.zeroize();

                let scanned = scan_res?;
                let sig_clone = sig_bytes.clone();
                let signed = scanned.sign(|_| Ok(sig_clone))?;
                let encrypted = signed.seal(transport.repo_key())?;
                let ciphertext = encrypted.into_ciphertext();

                transport.push_vault_bundle(dst_ref, &ciphertext, &sig_bytes, &commit_oid)?;

                eprintln!(
                    "git-remote-vault: [{}] signed by {} & AEAD sealed {} bytes",
                    dst_ref,
                    identity.did(),
                    ciphertext.len()
                );

                writeln!(stdout, "ok {dst_ref}")?;
                writeln!(stdout)?;
                stdout.flush()?;
            }
            cmd if cmd.starts_with("fetch ") => {
                let parts: Vec<&str> = cmd.split_whitespace().collect();
                let target_ref = parts.get(2).copied().unwrap_or("refs/heads/main");

                let (ciphertext, sig_bytes) = transport.read_vault_bundle(target_ref)?;

                let sealed = Packfile::from_ciphertext(ciphertext);
                let raw_pack = sealed.unseal(transport.repo_key(), &sig_bytes)?;

                identity.verify_packfile(&raw_pack, &sig_bytes)?;
                git_pack::unpack_packfile(&raw_pack)?;

                writeln!(stdout)?;
                stdout.flush()?;
            }
            other => {
                return Err(VaultError::Protocol(other.to_string()));
            }
        }
    }

    Ok(())
}

fn run() -> Result<(), VaultError> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("init") => {
            let identity = VaultIdentity::initialize_new()?;
            println!("Initialized new Sovereign Vault Identity:");
            println!("  DID: {}", identity.did());
            println!("  Keystore: ~/.config/git-remote-vault/identity.key (permissions: 0600)");
            return Ok(());
        }
        Some("backup") => {
            let identity = VaultIdentity::load()?;
            let mut code = identity.export_recovery_code();
            println!("=== SOVEREIGN VAULT OFFLINE RECOVERY SHEET ===");
            println!("DID: {}", identity.did());
            println!("\nStore this BLAKE3-checksummed recovery key offline (paper/USB):");
            println!("\n  {code}\n");
            code.zeroize();
            return Ok(());
        }
        Some("restore") => {
            let code_arg = args.get(2).map(String::as_str).ok_or_else(|| {
                VaultError::Crypto("Usage: git-remote-vault restore <RECOVERY_CODE>".into())
            })?;
            let identity = VaultIdentity::restore_from_code(code_arg)?;
            println!("Successfully restored Sovereign Vault Identity:");
            println!("  DID: {}", identity.did());
            println!("  Keystore: ~/.config/git-remote-vault/identity.key (permissions: 0600)");
            return Ok(());
        }
        Some("pubkey") => {
            let identity = VaultIdentity::load()?;
            println!("DID: {}", identity.did());
            println!("Collaborator Key: {}", identity.recipient_pubkey());
            return Ok(());
        }
        Some("share") => {
            let raw_url = args.get(2).map(String::as_str).ok_or_else(|| {
                VaultError::Protocol("Usage: git-remote-vault share <vault::URL> <vault:x25519:PUBKEY>".into())
            })?;
            let collab_key = args.get(3).map(String::as_str).ok_or_else(|| {
                VaultError::Protocol("Usage: git-remote-vault share <vault::URL> <vault:x25519:PUBKEY>".into())
            })?;
            let clean_url = raw_url.strip_prefix("vault::").unwrap_or(raw_url);
            let identity = VaultIdentity::load()?;
            let mut transport = BlindGitTransport::new(clean_url, &identity)?;
            let total = transport.share_with_recipient(&identity, collab_key)?;
            println!("Authorized collaborator on {clean_url} ({total} active recipient(s)).");
            return Ok(());
        }
        Some("revoke") => {
            let raw_url = args.get(2).map(String::as_str).ok_or_else(|| {
                VaultError::Protocol("Usage: git-remote-vault revoke <vault::URL> <vault:x25519:PUBKEY>".into())
            })?;
            let target_key = args.get(3).map(String::as_str).ok_or_else(|| {
                VaultError::Protocol("Usage: git-remote-vault revoke <vault::URL> <vault:x25519:PUBKEY>".into())
            })?;
            let clean_url = raw_url.strip_prefix("vault::").unwrap_or(raw_url);
            let identity = VaultIdentity::load()?;
            let mut transport = BlindGitTransport::new(clean_url, &identity)?;
            let total = transport.revoke_recipient(&identity, target_key)?;
            println!("Revoked collaborator and rotated DEK on {clean_url} ({total} active recipient(s)).");
            return Ok(());
        }
        Some("policy-init") => {
            let policy_path = PathBuf::from(".vaultpolicy");
            if policy_path.exists() {
                return Err(VaultError::Protocol(".vaultpolicy already exists in this directory".into()));
            }
            let template = concat!(
                "# git-remote-vault airlock policy\n",
                "# Add custom secret prefixes to reject on push:\n",
                "# block: corp_live_\n",
                "# block: postgres://\n\n",
                "# Allowlist known-safe dummy test fixtures or documentation examples:\n",
                "# allow: AK", "IAIOSFODNN7EXAMPLE\n"
            );
            fs::write(&policy_path, template)?;
            println!("Created .vaultpolicy airlock configuration.");
            return Ok(());
        }
        Some("doctor") => {
            return run_doctor();
        }
        Some("--help" | "-h" | "help") => {
            print_help();
            return Ok(());
        }
        _ => {}
    }

    let remote_url = args
        .get(2)
        .map(String::as_str)
        .ok_or_else(|| VaultError::Protocol("missing remote URL argument".into()))?;

    run_remote_helper(remote_url)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(VaultError::Io(ref err)) if err.kind() == io::ErrorKind::BrokenPipe => {
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("git-remote-vault error: {err}");
            ExitCode::FAILURE
        }
    }
}


#[cfg(test)]
mod security_audit {
    use super::*;
    use crate::airlock::typestate::VaultKey;
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x11u8; 32])
    }

    fn test_vault_key() -> VaultKey {
        VaultKey([0x22u8; 32])
    }

    #[test]
    fn airlock_blocks_leaked_secrets() {
        let scanner = SecretScanner::new();
        let leaked_aws = format!("let key = \"{}{}IOSFODNN7EXAMPLE\";", "AK", "IA");
        let raw = Packfile::ingest(b"dummy pack".to_vec());

        assert!(
            raw.scan(&scanner, leaked_aws.as_bytes()).is_err(),
            "airlock must reject AWS access keys"
        );

        let leaked_ghp = format!("token = \"{}{}1234567890abcdef\";", "gh", "p_");
        let raw_gh = Packfile::ingest(b"dummy pack".to_vec());
        assert!(
            raw_gh.scan(&scanner, leaked_ghp.as_bytes()).is_err(),
            "airlock must reject GitHub tokens"
        );
    }

    #[test]
    fn full_typestate_roundtrip_succeeds() -> TestResult {
        let scanner = SecretScanner::new();
        let signing_key = test_signing_key();
        let vault_key = test_vault_key();

        let original_pack = b"PACK\x00\x00\x00\x02clean rust source payload".to_vec();
        let clean_objects = b"fn main() { println!(\"hello sovereign vault\"); }";

        let scanned = Packfile::ingest(original_pack.clone()).scan(&scanner, clean_objects)?;

        let sig_bytes = signing_key.sign(&original_pack).to_bytes().to_vec();
        let sig_clone = sig_bytes.clone();

        let signed = scanned.sign(|_| Ok(sig_clone))?;
        let ciphertext = signed.seal(&vault_key)?.into_ciphertext();

        assert_ne!(ciphertext, original_pack, "ciphertext must not match plaintext");

        let unsealed = Packfile::from_ciphertext(ciphertext).unseal(&vault_key, &sig_bytes)?;

        let parsed_sig = Signature::from_slice(&sig_bytes)?;
        signing_key.verifying_key().verify(&unsealed, &parsed_sig)?;

        assert_eq!(unsealed, original_pack);
        Ok(())
    }

    #[test]
    fn rejects_tampered_ciphertext() -> TestResult {
        let scanner = SecretScanner::new();
        let signing_key = test_signing_key();
        let vault_key = test_vault_key();

        let payload = b"sensitive repository snapshot".to_vec();
        let sig_bytes = signing_key.sign(&payload).to_bytes().to_vec();
        let sig_clone = sig_bytes.clone();

        let mut ciphertext = Packfile::ingest(payload)
            .scan(&scanner, b"clean object")?
            .sign(|_| Ok(sig_clone))?
            .seal(&vault_key)?
            .into_ciphertext();

        if let Some(last_byte) = ciphertext.last_mut() {
            *last_byte ^= 0x01;
        }

        let res = Packfile::from_ciphertext(ciphertext).unseal(&vault_key, &sig_bytes);
        assert!(res.is_err(), "tampered ciphertext must fail Poly1305 tag check");
        Ok(())
    }

    #[test]
    fn rejects_tampered_signature_aad() -> TestResult {
        let scanner = SecretScanner::new();
        let signing_key = test_signing_key();
        let vault_key = test_vault_key();

        let payload = b"authenticated packfile".to_vec();
        let mut sig_bytes = signing_key.sign(&payload).to_bytes().to_vec();
        let sig_clone = sig_bytes.clone();

        let ciphertext = Packfile::ingest(payload)
            .scan(&scanner, b"clean object")?
            .sign(|_| Ok(sig_clone))?
            .seal(&vault_key)?
            .into_ciphertext();

        sig_bytes[0] ^= 0xFF;

        let res = Packfile::from_ciphertext(ciphertext).unseal(&vault_key, &sig_bytes);
        assert!(res.is_err(), "modified signature AAD must fail decryption");
        Ok(())
    }

    #[test]
    fn rejects_wrong_decryption_key() -> TestResult {
        let scanner = SecretScanner::new();
        let signing_key = test_signing_key();
        let vault_key = test_vault_key();
        let wrong_key = VaultKey([0x99u8; 32]);

        let payload = b"zero knowledge payload".to_vec();
        let sig_bytes = signing_key.sign(&payload).to_bytes().to_vec();
        let sig_clone = sig_bytes.clone();

        let ciphertext = Packfile::ingest(payload)
            .scan(&scanner, b"clean object")?
            .sign(|_| Ok(sig_clone))?
            .seal(&vault_key)?
            .into_ciphertext();

        let res = Packfile::from_ciphertext(ciphertext).unseal(&wrong_key, &sig_bytes);
        assert!(res.is_err(), "wrong master key must fail decryption");
        Ok(())
    }
}
