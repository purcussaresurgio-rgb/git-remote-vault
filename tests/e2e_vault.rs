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
