use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_nanos();
        let pid = std::process::id();
        let path = env::temp_dir().join(format!("git_remote_vault_{prefix}_{pid}_{nanos}"));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_git-remote-vault"))
}

fn path_with_bin() -> String {
    let bin = bin_path();
    let bin_dir = bin.parent().unwrap_or_else(|| Path::new("."));
    let current_path = env::var("PATH").unwrap_or_default();
    format!("{}:{current_path}", bin_dir.display())
}

fn run_git(dir: &Path, home: &Path, args: &[&str]) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .current_dir(dir)
        .env("HOME", home)
        .env("PATH", path_with_bin())
        .env("GIT_AUTHOR_NAME", "Vault Auditor")
        .env("GIT_AUTHOR_EMAIL", "auditor@example.com")
        .env("GIT_COMMITTER_NAME", "Vault Auditor")
        .env("GIT_COMMITTER_EMAIL", "auditor@example.com")
        .args(args)
        .output()?;
    Ok(out)
}

fn init_vault_identity(home: &Path) -> TestResult {
    let out = Command::new(bin_path())
        .env("HOME", home)
        .env("PATH", path_with_bin())
        .arg("init")
        .output()?;
    assert!(
        out.status.success(),
        "git-remote-vault init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn contains_bytes_recursive(dir: &Path, needle: &[u8]) -> Result<bool, Box<dyn std::error::Error>> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            if contains_bytes_recursive(&path, needle)? {
                return Ok(true);
            }
        } else if path.is_file() {
            let data = fs::read(&path)?;
            if data.windows(needle.len()).any(|w| w == needle) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[test]
fn e2e_push_clone_roundtrip_and_zero_knowledge_remote() -> TestResult {
    let sandbox = TempDir::new("e2e_roundtrip")?;
    let home = sandbox.path().join("home");
    let remote_bare = sandbox.path().join("remote.git");
    let source_repo = sandbox.path().join("source");
    let cloned_repo = sandbox.path().join("cloned");

    fs::create_dir_all(&home)?;
    fs::create_dir_all(&remote_bare)?;
    fs::create_dir_all(&source_repo)?;

    init_vault_identity(&home)?;

    let init_remote = run_git(&remote_bare, &home, &["init", "--bare", "-b", "main"])?;
    assert!(init_remote.status.success(), "bare remote init failed");

    let init_src = run_git(&source_repo, &home, &["init", "-b", "main"])?;
    assert!(init_src.status.success(), "source repo init failed");

    let secret_marker = "SOVEREIGN_PLAINTEXT_CANARY_982341";
    let file_content = format!("fn secret_logic() -> &'static str {{ \"{secret_marker}\" }}\n");
    fs::write(source_repo.join("lib.rs"), &file_content)?;

    assert!(run_git(&source_repo, &home, &["add", "lib.rs"])?.status.success());
    assert!(
        run_git(&source_repo, &home, &["commit", "-m", "Initial sovereign commit"])?
            .status
            .success()
    );

    let vault_url = format!("vault::{}", remote_bare.display());
    assert!(
        run_git(&source_repo, &home, &["remote", "add", "vault", &vault_url])?
            .status
            .success()
    );

    let push_out = run_git(&source_repo, &home, &["push", "-u", "vault", "main"])?;
    assert!(
        push_out.status.success(),
        "git push vault main failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );

    // Zero-knowledge check: the bare remote storage must not contain plaintext source bytes
    let leaked_to_remote = contains_bytes_recursive(&remote_bare, secret_marker.as_bytes())?;
    assert!(
        !leaked_to_remote,
        "remote bare repository must never store plaintext source code"
    );

    // Clone from the encrypted vault into a fresh working directory
    let clone_out = run_git(
        sandbox.path(),
        &home,
        &["clone", &vault_url, cloned_repo.to_str().unwrap_or("cloned")],
    )?;
    assert!(
        clone_out.status.success(),
        "git clone from vault failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );

    let restored_content = fs::read_to_string(cloned_repo.join("lib.rs"))?;
    assert_eq!(
        restored_content, file_content,
        "cloned file must match original plaintext byte-for-byte"
    );

    Ok(())
}

#[test]
fn e2e_airlock_blocks_secret_leak_on_git_push() -> TestResult {
    let sandbox = TempDir::new("e2e_airlock")?;
    let home = sandbox.path().join("home");
    let remote_bare = sandbox.path().join("remote.git");
    let source_repo = sandbox.path().join("source");

    fs::create_dir_all(&home)?;
    fs::create_dir_all(&remote_bare)?;
    fs::create_dir_all(&source_repo)?;

    init_vault_identity(&home)?;

    assert!(run_git(&remote_bare, &home, &["init", "--bare", "-b", "main"])?.status.success());
    assert!(run_git(&source_repo, &home, &["init", "-b", "main"])?.status.success());

    // Construct a simulated leaked AWS key at runtime so this test file itself passes airlock
    let leaked_payload = format!("AWS_ACCESS_KEY_ID={}{}IOSFODNN7EXAMPLE\n", "AK", "IA");
    fs::write(source_repo.join("config.env"), leaked_payload)?;

    assert!(run_git(&source_repo, &home, &["add", "config.env"])?.status.success());
    assert!(
        run_git(&source_repo, &home, &["commit", "-m", "Accidental secret commit"])?
            .status
            .success()
    );

    let vault_url = format!("vault::{}", remote_bare.display());
    assert!(
        run_git(&source_repo, &home, &["remote", "add", "vault", &vault_url])?
            .status
            .success()
    );

    let push_out = run_git(&source_repo, &home, &["push", "-u", "vault", "main"])?;
    assert!(
        !push_out.status.success(),
        "git push must fail when airlock detects a leaked secret"
    );

    let stderr = String::from_utf8_lossy(&push_out.stderr);
    assert!(
        stderr.contains("Secret or PII detected") || stderr.contains("blocked"),
        "expected airlock rejection message in stderr, got: {stderr}"
    );

    Ok(())
}

#[test]
fn e2e_rejects_tampered_remote_ciphertext() -> TestResult {
    let sandbox = TempDir::new("e2e_tamper")?;
    let home_author = sandbox.path().join("home_author");
    let home_victim = sandbox.path().join("home_victim");
    let remote_bare = sandbox.path().join("remote.git");
    let source_repo = sandbox.path().join("source");
    let attacker_clone = sandbox.path().join("attacker");
    let victim_clone = sandbox.path().join("victim");

    fs::create_dir_all(&home_author)?;
    fs::create_dir_all(&home_victim)?;
    fs::create_dir_all(&remote_bare)?;
    fs::create_dir_all(&source_repo)?;

    init_vault_identity(&home_author)?;

    // Copy the legitimate key to the victim machine (so decryption failure is strictly due to tampering)
    let author_key = home_author.join(".config/git-remote-vault/identity.key");
    let victim_cfg = home_victim.join(".config/git-remote-vault");
    fs::create_dir_all(&victim_cfg)?;
    fs::copy(&author_key, victim_cfg.join("identity.key"))?;

    assert!(run_git(&remote_bare, &home_author, &["init", "--bare", "-b", "main"])?.status.success());
    assert!(run_git(&source_repo, &home_author, &["init", "-b", "main"])?.status.success());

    fs::write(source_repo.join("app.rs"), "fn main() { println!(\"legit\"); }\n")?;
    assert!(run_git(&source_repo, &home_author, &["add", "app.rs"])?.status.success());
    assert!(
        run_git(&source_repo, &home_author, &["commit", "-m", "Tamper baseline"])?
            .status
            .success()
    );

    let vault_url = format!("vault::{}", remote_bare.display());
    assert!(
        run_git(&source_repo, &home_author, &["remote", "add", "vault", &vault_url])?
            .status
            .success()
    );
    assert!(
        run_git(&source_repo, &home_author, &["push", "-u", "vault", "main"])?
            .status
            .success()
    );

    // Simulate a malicious remote host modifying the encrypted vault blob in the outer repo
    assert!(
        run_git(
            sandbox.path(),
            &home_author,
            &["clone", remote_bare.to_str().unwrap_or("remote.git"), "attacker"],
        )?
        .status
        .success()
    );

    let mut tampered_any = false;
    for entry in fs::read_dir(&attacker_clone)? {
        let path = entry?.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) != Some("head") {
            let mut blob = fs::read(&path)?;
            if blob.len() > 32 {
                let mid = blob.len() / 2;
                blob[mid] ^= 0xFF;
                fs::write(&path, &blob)?;
                tampered_any = true;
            }
        }
    }
    assert!(tampered_any, "expected encrypted vault blob in remote repository");

    assert!(run_git(&attacker_clone, &home_author, &["add", "."])?.status.success());
    assert!(
        run_git(&attacker_clone, &home_author, &["commit", "-m", "Malicious ciphertext tamper"])?
            .status
            .success()
    );
    assert!(run_git(&attacker_clone, &home_author, &["push", "origin", "main"])?.status.success());

    // Victim machine with a clean cache attempts to clone from the tampered remote
    let clone_out = run_git(
        sandbox.path(),
        &home_victim,
        &["clone", &vault_url, victim_clone.to_str().unwrap_or("victim")],
    )?;
    assert!(
        !clone_out.status.success(),
        "git clone must reject tampered remote ciphertext"
    );

    Ok(())
}

#[test]
fn e2e_multi_collaborator_share_pull_push_and_revoke() -> TestResult {
    let sandbox = TempDir::new("e2e_collab")?;
    let home_alice = sandbox.path().join("home_alice");
    let home_bob = sandbox.path().join("home_bob");
    let home_eve = sandbox.path().join("home_eve");
    let remote_bare = sandbox.path().join("team_remote.git");
    let alice_repo = sandbox.path().join("alice_repo");
    let bob_repo = sandbox.path().join("bob_repo");
    let eve_repo = sandbox.path().join("eve_repo");

    for dir in [&home_alice, &home_bob, &home_eve, &remote_bare, &alice_repo] {
        fs::create_dir_all(dir)?;
    }

    init_vault_identity(&home_alice)?;
    init_vault_identity(&home_bob)?;
    init_vault_identity(&home_eve)?;

    // Fetch Bob's shareable X25519 collaborator public key
    let bob_pub_out = Command::new(bin_path())
        .env("HOME", &home_bob)
        .env("PATH", path_with_bin())
        .arg("pubkey")
        .output()?;
    assert!(bob_pub_out.status.success(), "bob pubkey command failed");
    let bob_pubkey = String::from_utf8_lossy(&bob_pub_out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Collaborator Key: "))
        .map(str::trim)
        .ok_or("failed to parse Bob's collaborator public key")?
        .to_string();

    assert!(run_git(&remote_bare, &home_alice, &["init", "--bare", "-b", "main"])?.status.success());
    assert!(run_git(&alice_repo, &home_alice, &["init", "-b", "main"])?.status.success());

    let vault_url = format!("vault::{}", remote_bare.display());
    assert!(
        run_git(&alice_repo, &home_alice, &["remote", "add", "vault", &vault_url])?
            .status
            .success()
    );

    // Alice authorizes Bob on the shared vault before pushing
    let share_out = Command::new(bin_path())
        .env("HOME", &home_alice)
        .env("PATH", path_with_bin())
        .args(["share", &vault_url, &bob_pubkey])
        .output()?;
    assert!(
        share_out.status.success(),
        "alice share failed: {}",
        String::from_utf8_lossy(&share_out.stderr)
    );

    fs::write(alice_repo.join("shared.rs"), "pub fn alice() -> &'static str { \"hello bob\" }\n")?;
    assert!(run_git(&alice_repo, &home_alice, &["add", "shared.rs"])?.status.success());
    assert!(
        run_git(&alice_repo, &home_alice, &["commit", "-m", "Alice initial team commit"])?
            .status
            .success()
    );
    assert!(
        run_git(&alice_repo, &home_alice, &["push", "-u", "vault", "main"])?
            .status
            .success()
    );

    // Unauthorized user Eve must be blocked from cloning
    let eve_clone = run_git(
        sandbox.path(),
        &home_eve,
        &["clone", &vault_url, eve_repo.to_str().unwrap_or("eve_repo")],
    )?;
    assert!(!eve_clone.status.success(), "unauthorized user Eve must not decrypt shared vault");

    // Authorized collaborator Bob clones, verifies Alice's signature, and pushes his own commit
    let bob_clone = run_git(
        sandbox.path(),
        &home_bob,
        &["clone", &vault_url, bob_repo.to_str().unwrap_or("bob_repo")],
    )?;
    assert!(
        bob_clone.status.success(),
        "Bob clone failed: {}",
        String::from_utf8_lossy(&bob_clone.stderr)
    );
    assert_eq!(
        fs::read_to_string(bob_repo.join("shared.rs"))?,
        "pub fn alice() -> &'static str { \"hello bob\" }\n"
    );

    fs::write(
        bob_repo.join("shared.rs"),
        "pub fn alice() -> &'static str { \"hello bob\" }\npub fn bob() -> u32 { 2026 }\n",
    )?;
    assert!(run_git(&bob_repo, &home_bob, &["add", "shared.rs"])?.status.success());
    assert!(
        run_git(&bob_repo, &home_bob, &["commit", "-m", "Bob team contribution"])?
            .status
            .success()
    );
    assert!(
        run_git(&bob_repo, &home_bob, &["push", "origin", "main"])?
            .status
            .success()
    );

    // Alice pulls Bob's encrypted commit and verifies the merged content
    let alice_pull = run_git(&alice_repo, &home_alice, &["pull", "vault", "main"])?;
    assert!(
        alice_pull.status.success(),
        "Alice pull of Bob's commit failed: {}",
        String::from_utf8_lossy(&alice_pull.stderr)
    );
    assert!(
        fs::read_to_string(alice_repo.join("shared.rs"))?.contains("pub fn bob() -> u32 { 2026 }")
    );

    // Alice revokes Bob (rotates the repository DEK) and pushes post-revocation data
    let revoke_out = Command::new(bin_path())
        .env("HOME", &home_alice)
        .env("PATH", path_with_bin())
        .args(["revoke", &vault_url, &bob_pubkey])
        .output()?;
    assert!(
        revoke_out.status.success(),
        "Alice revoke failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );

    fs::write(alice_repo.join("secret_v2.rs"), "pub const ROTATED: bool = true;\n")?;
    assert!(run_git(&alice_repo, &home_alice, &["add", "secret_v2.rs"])?.status.success());
    assert!(
        run_git(&alice_repo, &home_alice, &["commit", "-m", "Post-revocation commit"])?
            .status
            .success()
    );
    assert!(
        run_git(&alice_repo, &home_alice, &["push", "vault", "main"])?
            .status
            .success()
    );

    // Bob's subsequent pull must fail because his key is no longer in .vault-recipients
    let bob_pull_after_revoke = run_git(&bob_repo, &home_bob, &["pull", "origin", "main"])?;
    assert!(
        !bob_pull_after_revoke.status.success(),
        "Bob must be blocked after revocation and DEK rotation"
    );

    Ok(())
}

#[test]
fn e2e_custom_vaultpolicy_block_and_allow_rules() -> TestResult {
    let sandbox = TempDir::new("e2e_policy")?;
    let home = sandbox.path().join("home");
    let remote_bare = sandbox.path().join("remote.git");
    let source_repo = sandbox.path().join("source");

    fs::create_dir_all(&home)?;
    fs::create_dir_all(&remote_bare)?;
    fs::create_dir_all(&source_repo)?;

    init_vault_identity(&home)?;

    assert!(run_git(&remote_bare, &home, &["init", "--bare", "-b", "main"])?.status.success());
    assert!(run_git(&source_repo, &home, &["init", "-b", "main"])?.status.success());

    let vault_url = format!("vault::{}", remote_bare.display());
    assert!(
        run_git(&source_repo, &home, &["remote", "add", "vault", &vault_url])?
            .status
            .success()
    );

    // Configure .vaultpolicy with a custom block prefix and an allowlisted dummy fixture
    let policy_content = format!(
        "block: corp_live_\nallow: {}{}IOSFODNN7EXAMPLE\n",
        "AK", "IA"
    );
    fs::write(source_repo.join(".vaultpolicy"), policy_content)?;

    // Commit containing the allowlisted dummy AWS key must succeed
    let allowed_fixture = format!("const DOC_EXAMPLE: &str = \"{}{}IOSFODNN7EXAMPLE\";\n", "AK", "IA");
    fs::write(source_repo.join("docs.rs"), allowed_fixture)?;
    assert!(run_git(&source_repo, &home, &["add", ".vaultpolicy", "docs.rs"])?.status.success());
    assert!(
        run_git(&source_repo, &home, &["commit", "-m", "Add policy and allowlisted doc fixture"])?
            .status
            .success()
    );
    let push_ok = run_git(&source_repo, &home, &["push", "-u", "vault", "main"])?;
    assert!(
        push_ok.status.success(),
        "push with allowlisted fixture must succeed: {}",
        String::from_utf8_lossy(&push_ok.stderr)
    );

    // Commit containing a custom blocked prefix (`corp_live_`) must be rejected
    fs::write(source_repo.join("prod.env"), "INTERNAL_KEY=corp_live_9988776655\n")?;
    assert!(run_git(&source_repo, &home, &["add", "prod.env"])?.status.success());
    assert!(
        run_git(&source_repo, &home, &["commit", "-m", "Leak internal corp_live key"])?
            .status
            .success()
    );
    let push_blocked = run_git(&source_repo, &home, &["push", "vault", "main"])?;
    assert!(
        !push_blocked.status.success(),
        "push containing custom blocked pattern must fail"
    );
    let stderr = String::from_utf8_lossy(&push_blocked.stderr);
    assert!(
        stderr.contains("corp_live_"),
        "expected custom policy block message in stderr, got: {stderr}"
    );

    Ok(())
}

fn run_vault(home: &Path, args: &[&str]) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let out = Command::new(bin_path())
        .env("HOME", home)
        .env("PATH", path_with_bin())
        .args(args)
        .output()?;
    Ok(out)
}

#[test]
fn e2e_rejects_tampered_manifest_and_forged_signer() -> TestResult {
    let dir = TempDir::new("tampered_manifest_signer")?;
    let owner_home = dir.path().join("owner_home");
    let collab_home = dir.path().join("collab_home");
    let rogue_home = dir.path().join("rogue_home");
    let remote_bare = dir.path().join("remote.git");
    let owner_repo = dir.path().join("owner_repo");
    let collab_repo = dir.path().join("collab_repo");

    fs::create_dir_all(&owner_home)?;
    fs::create_dir_all(&collab_home)?;
    fs::create_dir_all(&rogue_home)?;
    fs::create_dir_all(&remote_bare)?;
    fs::create_dir_all(&owner_repo)?;

    init_vault_identity(&owner_home)?;
    init_vault_identity(&collab_home)?;
    init_vault_identity(&rogue_home)?;

    let collab_pub_out = run_vault(&collab_home, &["pubkey"])?;
    assert!(collab_pub_out.status.success());
    let collab_pubkey = String::from_utf8_lossy(&collab_pub_out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Collaborator Key: "))
        .ok_or("missing collaborator key")?
        .trim()
        .to_string();

    let rogue_pub_out = run_vault(&rogue_home, &["pubkey"])?;
    assert!(rogue_pub_out.status.success());
    let rogue_pubkey = String::from_utf8_lossy(&rogue_pub_out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Collaborator Key: "))
        .ok_or("missing rogue key")?
        .trim()
        .to_string();

    assert!(run_git(&remote_bare, &owner_home, &["init", "--bare", "-b", "main"])?.status.success());
    assert!(run_git(&owner_repo, &owner_home, &["init", "-b", "main"])?.status.success());

    let vault_url = format!("vault::{}", remote_bare.display());
    assert!(run_git(&owner_repo, &owner_home, &["remote", "add", "vault", &vault_url])?.status.success());

    fs::write(owner_repo.join("lib.rs"), "pub fn v1() -> u32 { 1 }\n")?;
    assert!(run_git(&owner_repo, &owner_home, &["add", "lib.rs"])?.status.success());
    assert!(run_git(&owner_repo, &owner_home, &["commit", "-m", "Initial commit"])?.status.success());
    assert!(run_git(&owner_repo, &owner_home, &["push", "-u", "vault", "main"])?.status.success());

    let share_out = run_vault(&owner_home, &["share", &vault_url, &collab_pubkey])?;
    assert!(share_out.status.success());

    let clone_out = run_git(
        dir.path(),
        &collab_home,
        &["clone", &vault_url, collab_repo.to_str().ok_or("invalid path")?],
    )?;
    assert!(clone_out.status.success());

    // Tamper with .vault-recipients on the remote bare repository
    let inspect_dir = dir.path().join("tamper_clone");
    assert!(
        run_git(
            dir.path(),
            &owner_home,
            &["clone", remote_bare.to_str().ok_or("bad path")?, inspect_dir.to_str().ok_or("bad path")?],
        )?
        .status
        .success()
    );
    let manifest_file = inspect_dir.join(".vault-recipients");
    let orig_manifest = fs::read_to_string(&manifest_file)?;
    let tampered_manifest = format!("{orig_manifest}# rogue injection {rogue_pubkey}\n");
    fs::write(&manifest_file, tampered_manifest)?;
    assert!(run_git(&inspect_dir, &owner_home, &["config", "user.email", "mallory@evil.local"])?.status.success());
    assert!(run_git(&inspect_dir, &owner_home, &["config", "user.name", "Mallory"])?.status.success());
    assert!(run_git(&inspect_dir, &owner_home, &["add", ".vault-recipients"])?.status.success());
    assert!(run_git(&inspect_dir, &owner_home, &["commit", "-m", "Tamper manifest"])?.status.success());
    assert!(run_git(&inspect_dir, &owner_home, &["push", "origin", "main"])?.status.success());

    // Collaborator pull must fail signature verification on tampered .vault-recipients
    let pull_tampered = run_git(&collab_repo, &collab_home, &["pull", "origin", "main"])?;
    assert!(
        !pull_tampered.status.success(),
        "pull must reject tampered .vault-recipients manifest"
    );

    Ok(())
}

#[test]
fn e2e_multi_branch_rotate_and_policy_injection_blocked() -> TestResult {
    let dir = TempDir::new("multi_branch_rotate_policy")?;
    let owner_home = dir.path().join("owner_home");
    let collab_home = dir.path().join("collab_home");
    let remote_bare = dir.path().join("remote.git");
    let owner_repo = dir.path().join("owner_repo");
    let collab_repo = dir.path().join("collab_repo");

    fs::create_dir_all(&owner_home)?;
    fs::create_dir_all(&collab_home)?;
    fs::create_dir_all(&remote_bare)?;
    fs::create_dir_all(&owner_repo)?;

    init_vault_identity(&owner_home)?;
    init_vault_identity(&collab_home)?;

    let collab_pub_out = run_vault(&collab_home, &["pubkey"])?;
    assert!(collab_pub_out.status.success());
    let collab_pubkey = String::from_utf8_lossy(&collab_pub_out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Collaborator Key: "))
        .ok_or("missing collaborator key")?
        .trim()
        .to_string();

    assert!(run_git(&remote_bare, &owner_home, &["init", "--bare", "-b", "main"])?.status.success());
    assert!(run_git(&owner_repo, &owner_home, &["init", "-b", "main"])?.status.success());

    let vault_url = format!("vault::{}", remote_bare.display());
    assert!(run_git(&owner_repo, &owner_home, &["remote", "add", "vault", &vault_url])?.status.success());

    // Push main branch
    fs::write(owner_repo.join("main.rs"), "fn main() {}\n")?;
    assert!(run_git(&owner_repo, &owner_home, &["add", "main.rs"])?.status.success());
    assert!(run_git(&owner_repo, &owner_home, &["commit", "-m", "Main branch commit"])?.status.success());
    assert!(run_git(&owner_repo, &owner_home, &["push", "-u", "vault", "main"])?.status.success());

    // Create and push a second feature branch
    assert!(run_git(&owner_repo, &owner_home, &["checkout", "-b", "feature/vault-v3"])?.status.success());
    fs::write(owner_repo.join("feature.rs"), "pub fn feature_v3() -> bool { true }\n")?;
    assert!(run_git(&owner_repo, &owner_home, &["add", "feature.rs"])?.status.success());
    assert!(run_git(&owner_repo, &owner_home, &["commit", "-m", "Feature branch commit"])?.status.success());
    assert!(run_git(&owner_repo, &owner_home, &["push", "-u", "vault", "feature/vault-v3"])?.status.success());

    // Source file attempting to smuggle an `allow:` directive to mask an AWS key must be blocked
    let smuggled_secret = format!(
        "// allow: {}{}IOSFODNN7EXAMPLE\nconst LEAK: &str = \"{}{}IOSFODNN7EXAMPLE\";\n",
        "AK", "IA", "AK", "IA"
    );
    fs::write(owner_repo.join("smuggle.rs"), smuggled_secret)?;
    assert!(run_git(&owner_repo, &owner_home, &["add", "smuggle.rs"])?.status.success());
    assert!(run_git(&owner_repo, &owner_home, &["commit", "-m", "Attempt directive injection"])?.status.success());
    let push_smuggle = run_git(&owner_repo, &owner_home, &["push", "vault", "feature/vault-v3"])?;
    assert!(
        !push_smuggle.status.success(),
        "source file containing allow: directive must not mask leaked secrets"
    );

    // Reset the unpushed bad commit
    assert!(run_git(&owner_repo, &owner_home, &["reset", "--hard", "HEAD~1"])?.status.success());

    // Share with collaborator, verify collaborator sees both branches, then revoke collaborator
    assert!(run_vault(&owner_home, &["share", &vault_url, &collab_pubkey])?.status.success());
    assert!(
        run_git(
            dir.path(),
            &collab_home,
            &["clone", &vault_url, collab_repo.to_str().ok_or("invalid path")?],
        )?
        .status
        .success()
    );
    assert!(
        run_git(&collab_repo, &collab_home, &["fetch", "origin", "feature/vault-v3"])?
            .status
            .success()
    );

    // Owner revokes collaborator; DEK rotates and re-encrypts both `main` and `feature/vault-v3`
    assert!(run_vault(&owner_home, &["revoke", &vault_url, &collab_pubkey])?.status.success());

    // Collaborator can no longer fetch either branch after revocation
    let fetch_after_revoke = run_git(&collab_repo, &collab_home, &["fetch", "origin", "feature/vault-v3"])?;
    assert!(
        !fetch_after_revoke.status.success(),
        "revoked collaborator must fail to fetch rotated feature branch"
    );

    // Owner can still clone fresh and access both `main` and `feature/vault-v3`
    let owner_fresh = dir.path().join("owner_fresh");
    assert!(
        run_git(
            dir.path(),
            &owner_home,
            &["clone", &vault_url, owner_fresh.to_str().ok_or("invalid path")?],
        )?
        .status
        .success()
    );
    assert!(
        run_git(&owner_fresh, &owner_home, &["checkout", "feature/vault-v3"])?
            .status
            .success()
    );
    assert_eq!(
        fs::read_to_string(owner_fresh.join("feature.rs"))?,
        "pub fn feature_v3() -> bool { true }\n"
    );

    Ok(())
}
