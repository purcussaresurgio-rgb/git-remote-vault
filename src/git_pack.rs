use std::io::Write;
use std::process::{Command, Stdio};
use crate::error::VaultError;

pub struct ScannableObjects {
    pub regular_objects: Vec<u8>,
    pub policy_objects: Vec<u8>,
}

/// Reads `.vaultpolicy` directly from the committed `src_ref` tree if present.
pub fn read_policy_from_ref(src_ref: &str) -> Result<Option<String>, VaultError> {
    let spec = format!("{src_ref}:.vaultpolicy");
    let out = Command::new("git")
        .args(["show", &spec])
        .output()?;
    if out.status.success() {
        Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()))
    } else {
        Ok(None)
    }
}

/// Streams uncompressed object contents reachable from `src_ref`, separating `.vaultpolicy`
/// files from regular repository objects so policy directives cannot mask secrets in other files.
pub fn extract_uncompressed_objects(src_ref: &str) -> Result<ScannableObjects, VaultError> {
    let rev_out = Command::new("git")
        .args(["rev-list", "--objects", src_ref])
        .output()?;

    if !rev_out.status.success() {
        return Err(VaultError::Protocol(format!(
            "failed to list objects for ref: {src_ref}"
        )));
    }

    let mut regular_oids = Vec::new();
    let mut policy_oids = Vec::new();

    for line in String::from_utf8_lossy(&rev_out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.split_once(' ') {
            Some((oid, path)) if path == ".vaultpolicy" || path.ends_with("/.vaultpolicy") => {
                policy_oids.push(oid.to_string());
            }
            Some((oid, _)) => regular_oids.push(oid.to_string()),
            None => regular_oids.push(trimmed.to_string()),
        }
    }

    let batch_cat = |oids: &[String]| -> Result<Vec<u8>, VaultError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        let mut cat = Command::new("git")
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = cat.stdin.take() {
            for oid in oids {
                writeln!(stdin, "{oid}")?;
            }
        }
        let out = cat.wait_with_output()?;
        if !out.status.success() {
            return Err(VaultError::Protocol("git cat-file --batch failed".into()));
        }
        Ok(out.stdout)
    };

    Ok(ScannableObjects {
        regular_objects: batch_cat(&regular_oids)?,
        policy_objects: batch_cat(&policy_oids)?,
    })
}

/// Bundles all Git objects reachable from `src_ref` into a raw binary packfile stream.
pub fn create_packfile(src_ref: &str) -> Result<Vec<u8>, VaultError> {
    let mut rev_list = Command::new("git")
        .args(["rev-list", "--objects", src_ref])
        .stdout(Stdio::piped())
        .spawn()?;

    let rev_stdout = rev_list
        .stdout
        .take()
        .ok_or_else(|| VaultError::Protocol("failed to capture git rev-list output".into()))?;

    let pack_objects = Command::new("git")
        .args(["pack-objects", "--stdout", "--quiet"])
        .stdin(Stdio::from(rev_stdout))
        .stdout(Stdio::piped())
        .spawn()?;

    let pack_output = pack_objects.wait_with_output()?;
    let rev_status = rev_list.wait()?;

    if !rev_status.success() || !pack_output.status.success() {
        return Err(VaultError::Protocol(format!(
            "failed to pack objects for ref: {src_ref}"
        )));
    }

    Ok(pack_output.stdout)
}

/// Unpacks a raw binary packfile back into a local Git repository (used during fetch/clone).
pub fn unpack_packfile(pack_bytes: &[u8]) -> Result<(), VaultError> {
    let mut index_pack = Command::new("git")
        .args(["index-pack", "--stdin", "--fix-thin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    if let Some(mut stdin) = index_pack.stdin.take() {
        stdin.write_all(pack_bytes)?;
    }

    let status = index_pack.wait()?;
    if status.success() {
        return Ok(());
    }

    let mut unpack = Command::new("git")
        .args(["unpack-objects", "-q"])
        .stdin(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = unpack.stdin.take() {
        stdin.write_all(pack_bytes)?;
    }

    let fallback_status = unpack.wait()?;
    if !fallback_status.success() {
        return Err(VaultError::Protocol("git unpack-objects failed".into()));
    }

    Ok(())
}
