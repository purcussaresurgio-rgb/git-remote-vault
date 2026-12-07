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
use hardware::{signer::VaultIdentity, ssh_agent};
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
            let mode_label = if id.is_hardware_backed() {
                "Hardware / ssh-agent"
            } else {
                "Software keystore"
            };
            println!("[OK] Identity loaded: {} ({mode_label})", id.did());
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

    match ssh_agent::list_ed25519_keys() {
        Ok(keys) => println!(
            "[OK] ssh-agent reachable ({} Ed25519 / FIDO2 key(s) loaded)",
            keys.len()
        ),
        Err(_) => println!("[INFO] ssh-agent not active or no Ed25519 keys loaded"),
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
    println!("  git-remote-vault init [--ssh-agent] Generate a software or hardware-backed identity");
    println!("  git-remote-vault agent-status       List Ed25519 / FIDO2 keys in active ssh-agent");
    println!("  git-remote-vault pubkey             Display your shareable v3 collaborator public key");
    println!("  git-remote-vault share <URL> <KEY>  Authorize a collaborator key on a vault");
    println!("  git-remote-vault revoke <URL> <KEY> Revoke a collaborator, rotate DEK & re-encrypt");
    println!("  git-remote-vault policy-init        Generate a starter .vaultpolicy airlock rule file");
    println!("  git-remote-vault backup             Export BLAKE3-checksummed offline recovery code");
    println!("  git-remote-vault restore <CODE>     Restore identity from an offline recovery code");
    println!("  git-remote-vault doctor             Verify keystore, agent, permissions & PATH");
    println!("\nGIT REMOTE USAGE:");
    println!("  git remote add vault vault::git@github.com:<user>/<repo>.git");
    println!("  git push -u vault main");
    println!("  git clone vault::git@github.com:<user>/<repo>.git");
}
fn process_single_push(
    push_spec: &str,
    identity: &VaultIdentity,
    transport: &mut BlindGitTransport,
    fallback_scanner: &SecretScanner,
    added_files: &mut Vec<String>,
    removed_files: &mut Vec<String>,
    stdout: &mut impl Write,
) -> Result<(), VaultError> {
    let (raw_src, raw_dst) = push_spec.split_once(':').ok_or_else(|| {
        VaultError::Protocol(format!("invalid push refspec: {push_spec}"))
    })?;
    let src_ref = raw_src.trim().trim_start_matches('+');
    let dst_ref = raw_dst.trim().trim_start_matches('+');

    if src_ref.is_empty() {
        let deleted = transport.stage_delete_ref(dst_ref)?;
        removed_files.extend(deleted);
        eprintln!("git-remote-vault: [{}] deleted encrypted ref", dst_ref);
        writeln!(stdout, "ok {dst_ref}")?;
        return Ok(());
    }

    let ref_policy = git_pack::read_policy_from_ref(src_ref)?;
    let parsed_scanner = match &ref_policy {
        Some(policy_str) => Some(SecretScanner::from_policy_str(policy_str)?),
        None => None,
    };
    let active_scanner = parsed_scanner.as_ref().unwrap_or(fallback_scanner);

    let rev_out = Command::new("git").args(["rev-parse", src_ref]).output()?;
    if !rev_out.status.success() {
        return Err(VaultError::Protocol(format!("unknown source ref: {src_ref}")));
    }
    let commit_oid = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();

    let mut objects = git_pack::extract_uncompressed_objects(src_ref)?;
    if !objects.policy_objects.is_empty() {
        active_scanner.inspect_policy_blob(&objects.policy_objects)?;
        objects.policy_objects.zeroize();
    }

    let raw_pack = git_pack::create_packfile(src_ref)?;
    let sig_bytes = identity.sign_packfile(&raw_pack)?;

    let raw = Packfile::ingest(raw_pack);
    let scan_res = raw.scan(active_scanner, &objects.regular_objects);
    objects.regular_objects.zeroize();
    let verified = scan_res?;
    if let Some(manifest_file) = transport.ensure_manifest(identity)? {
        added_files.push(manifest_file);
    }

    let signed = verified.sign(|_| Ok(sig_bytes.clone()))?;
    let sealed = signed.seal(transport.repo_key())?;
    let ciphertext = sealed.into_ciphertext();

    let staged = transport.stage_vault_bundle(
        identity,
        dst_ref,
        &commit_oid,
        &ciphertext,
        &sig_bytes,
    )?;
    added_files.extend(staged);

    eprintln!(
        "git-remote-vault: [{}] airlock clean, Ed25519 signed & XChaCha20 encrypted ({} bytes)",
        dst_ref,
        ciphertext.len()
    );
    writeln!(stdout, "ok {dst_ref}")?;
    Ok(())
}

fn run_remote_helper(remote_url: &str) -> Result<(), VaultError> {
    let identity = VaultIdentity::load()?;
    let mut transport = BlindGitTransport::new(remote_url, &identity)?;
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let repo_root = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
            } else {
                None
            }
        });
    let fallback_scanner = match repo_root.as_deref() {
        Some(dir) => SecretScanner::load_from_dir(dir)?,
        None => SecretScanner::new(),
    };
    let mut lines = stdin.lock().lines();
    while let Some(line_res) = lines.next() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }

        match trimmed {
            "capabilities" => {
                writeln!(stdout, "push")?;
                writeln!(stdout, "fetch")?;
                writeln!(stdout)?;
                stdout.flush()?;
            }
            cmd if cmd == "list" || cmd == "list for-push" => {
                transport.sync_down()?;
                let refs = transport.list_refs()?;
                for (oid, git_ref) in &refs {
                    writeln!(stdout, "{oid} {git_ref}")?;
                }
                if let Some((_, default_branch)) = refs
                    .iter()
                    .find(|(_, r)| r == "refs/heads/main")
                    .or_else(|| refs.iter().find(|(_, r)| r.starts_with("refs/heads/")))
                {
                    writeln!(stdout, "@{default_branch} HEAD")?;
                }
                writeln!(stdout)?;
                stdout.flush()?;
            }
            cmd if cmd.starts_with("push ") => {
                let mut added_files = Vec::new();
                let mut removed_files = Vec::new();
                let first_spec = cmd.strip_prefix("push ").unwrap_or_default();
                process_single_push(
                    first_spec,
                    &identity,
                    &mut transport,
                    &fallback_scanner,
                    &mut added_files,
                    &mut removed_files,
                    &mut stdout,
                )?;

                for next_res in lines.by_ref() {
                    let next_line = next_res?;
                    let next_trimmed = next_line.trim();
                    if next_trimmed.is_empty() {
                        break;
                    }
                    if let Some(spec) = next_trimmed.strip_prefix("push ") {
                        process_single_push(
                            spec,
                            &identity,
                            &mut transport,
                            &fallback_scanner,
                            &mut added_files,
                            &mut removed_files,
                            &mut stdout,
                        )?;
                    } else {
                        return Err(VaultError::Protocol(format!(
                            "unexpected command in push batch: {next_trimmed}"
                        )));
                    }
                }

                transport.flush_staged_changes(
                    &added_files,
                    &removed_files,
                    "vault: update encrypted packfile",
                )?;

                writeln!(stdout)?;
                stdout.flush()?;
            }
            cmd if cmd.starts_with("fetch ") => {
                let mut specs = vec![cmd.strip_prefix("fetch ").unwrap_or_default().to_string()];
                for next_res in lines.by_ref() {
                    let next_line = next_res?;
                    let next_trimmed = next_line.trim();
                    if next_trimmed.is_empty() {
                        break;
                    }
                    if let Some(spec) = next_trimmed.strip_prefix("fetch ") {
                        specs.push(spec.to_string());
                    } else {
                        return Err(VaultError::Protocol(format!(
                            "unexpected command in fetch batch: {next_trimmed}"
                        )));
                    }
                }

                for spec in specs {
                    let parts: Vec<&str> = spec.split_whitespace().collect();
                    let git_ref = parts
                        .get(1)
                        .ok_or_else(|| VaultError::Protocol(format!("invalid fetch spec: {spec}")))?;
                    let (ciphertext, sig_bytes) = transport.read_vault_bundle(git_ref)?;
                    let sealed = Packfile::from_ciphertext(ciphertext);
                    let raw_pack = sealed.unseal(transport.repo_key(), &sig_bytes)?;
                    identity.verify_packfile(
                        &raw_pack,
                        &sig_bytes,
                        transport.authorized_signers(),
                    )?;
                    git_pack::unpack_packfile(&raw_pack)?;
                    eprintln!("git-remote-vault: [{}] Ed25519 verified & decrypted", git_ref);
                }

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
            let use_agent = args.get(2).map(String::as_str) == Some("--ssh-agent");
            let identity = if use_agent {
                VaultIdentity::initialize_from_ssh_agent()?
            } else {
                VaultIdentity::initialize_new()?
            };
            println!(
                "Initialized new Sovereign Vault Identity ({}):",
                if identity.is_hardware_backed() {
                    "Hardware / ssh-agent"
                } else {
                    "Software"
                }
            );
            println!("  DID: {}", identity.did());
            println!("  Keystore: ~/.config/git-remote-vault/identity.key (permissions: 0600)");
            return Ok(());
        }
        Some("agent-status") => {
            let keys = ssh_agent::list_ed25519_keys()?;
            if keys.is_empty() {
                println!("No Ed25519 or FIDO2 sk-ssh-ed25519 keys loaded in active ssh-agent.");
            } else {
                println!("Active ssh-agent Ed25519 / FIDO2 keys ({}):", keys.len());
                for key in keys {
                    println!(
                        "  did:key:ed25519:{} [{}] ({})",
                        hex::encode(key.pubkey_bytes),
                        key.key_type,
                        key.comment
                    );
                }
            }
            return Ok(());
        }
        Some("backup") => {
            let identity = VaultIdentity::load()?;
            let mut code = identity.export_recovery_code()?;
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
                VaultError::Protocol("Usage: git-remote-vault share <vault::URL> <vault:v3:PUBKEY>".into())
            })?;
            let collab_key = args.get(3).map(String::as_str).ok_or_else(|| {
                VaultError::Protocol("Usage: git-remote-vault share <vault::URL> <vault:v3:PUBKEY>".into())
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
                VaultError::Protocol("Usage: git-remote-vault revoke <vault::URL> <vault:v3:PUBKEY>".into())
            })?;
            let target_key = args.get(3).map(String::as_str).ok_or_else(|| {
                VaultError::Protocol("Usage: git-remote-vault revoke <vault::URL> <vault:v3:PUBKEY>".into())
            })?;
            let clean_url = raw_url.strip_prefix("vault::").unwrap_or(raw_url);
            let identity = VaultIdentity::load()?;
            let mut transport = BlindGitTransport::new(clean_url, &identity)?;
            let total = transport.revoke_recipient(&identity, target_key)?;
            println!(
                "Revoked collaborator, rotated DEK, and re-encrypted active refs on {clean_url} ({total} active recipient(s))."
            );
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
    use ed25519_dalek::{Signer, SigningKey};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x11u8; 32])
    }

    fn test_vault_key() -> VaultKey {
        VaultKey([0x22u8; 32])
    }

    fn make_sig_bundle(signing_key: &SigningKey, data: &[u8]) -> Vec<u8> {
        let sig = signing_key.sign(blake3::hash(data).as_bytes()).to_bytes();
        let mut bundle = Vec::with_capacity(96);
        bundle.extend_from_slice(signing_key.verifying_key().as_bytes());
        bundle.extend_from_slice(&sig);
        bundle
    }

    #[test]
    fn full_typestate_roundtrip_succeeds() -> TestResult {
        let scanner = SecretScanner::new();
        let signing_key = test_signing_key();
        let vault_key = test_vault_key();

        let pack_data = b"PACK\x00\x00\x00\x02clean commit payload";
        let full_sig = make_sig_bundle(&signing_key, pack_data);

        let raw = Packfile::ingest(pack_data.to_vec());
        let verified = raw.scan(&scanner, &[])?;
        let signed = verified.sign(|_| Ok(full_sig.clone()))?;
        let sealed = signed.seal(&vault_key)?;
        let unsealed = sealed.unseal(&vault_key, &full_sig)?;
        assert_eq!(unsealed, pack_data);
        Ok(())
    }

    #[test]
    fn rejects_wrong_decryption_key() -> TestResult {
        let scanner = SecretScanner::new();
        let signing_key = test_signing_key();
        let vault_key = test_vault_key();
        let wrong_key = VaultKey([0x99u8; 32]);

        let pack_data = b"PACK\x00\x00\x00\x02confidential payload";
        let full_sig = make_sig_bundle(&signing_key, pack_data);

        let raw = Packfile::ingest(pack_data.to_vec());
        let verified = raw.scan(&scanner, &[])?;
        let signed = verified.sign(|_| Ok(full_sig.clone()))?;
        let sealed = signed.seal(&vault_key)?;
        assert!(sealed.unseal(&wrong_key, &full_sig).is_err());
        Ok(())
    }

    #[test]
    fn rejects_tampered_ciphertext() -> TestResult {
        let scanner = SecretScanner::new();
        let signing_key = test_signing_key();
        let vault_key = test_vault_key();

        let pack_data = b"PACK\x00\x00\x00\x02integrity test";
        let full_sig = make_sig_bundle(&signing_key, pack_data);

        let raw = Packfile::ingest(pack_data.to_vec());
        let verified = raw.scan(&scanner, &[])?;
        let signed = verified.sign(|_| Ok(full_sig.clone()))?;
        let sealed = signed.seal(&vault_key)?;
        let mut ct = sealed.into_ciphertext();
        if let Some(last) = ct.last_mut() {
            *last ^= 0xFF;
        }
        let tampered = Packfile::from_ciphertext(ct);
        assert!(tampered.unseal(&vault_key, &full_sig).is_err());
        Ok(())
    }

    #[test]
    fn rejects_tampered_signature_aad() -> TestResult {
        let scanner = SecretScanner::new();
        let signing_key = test_signing_key();
        let vault_key = test_vault_key();

        let pack_data = b"PACK\x00\x00\x00\x02aad binding test";
        let full_sig = make_sig_bundle(&signing_key, pack_data);

        let raw = Packfile::ingest(pack_data.to_vec());
        let verified = raw.scan(&scanner, &[])?;
        let signed = verified.sign(|_| Ok(full_sig.clone()))?;
        let sealed = signed.seal(&vault_key)?;
        let ct = sealed.into_ciphertext();
        let mut bad_sig = full_sig;
        bad_sig[0] ^= 0x01;
        let bound = Packfile::from_ciphertext(ct);
        assert!(bound.unseal(&vault_key, &bad_sig).is_err());
        Ok(())
    }

    #[test]
    fn airlock_blocks_leaked_secrets() {
        let scanner = SecretScanner::new();
        let leaked = format!("const KEY: &str = \"{}{}IOSFODNN7EXAMPLE\";", "AK", "IA");
        let raw = Packfile::ingest(b"PACK".to_vec());
        assert!(raw.scan(&scanner, leaked.as_bytes()).is_err());
    }
}
