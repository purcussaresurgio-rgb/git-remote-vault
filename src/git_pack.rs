use std::io::Write;
use std::process::{Command, Stdio};
use crate::error::VaultError;

/// Streams uncompressed object contents reachable from `src_ref` so the secret
/// scanner inspects plaintext code rather than zlib-compressed packfile bytes.
pub fn extract_uncompressed_objects(src_ref: &str) -> Result<Vec<u8>, VaultError> {
    let mut rev_list = Command::new("git")
        .args(["rev-list", "--objects", "--no-object-names", src_ref])
        .stdout(Stdio::piped())
        .spawn()?;

    let rev_stdout = rev_list
        .stdout
        .take()
        .ok_or_else(|| VaultError::Protocol("failed to capture git rev-list output".into()))?;

    let cat_file = Command::new("git")
        .args(["cat-file", "--batch"])
        .stdin(Stdio::from(rev_stdout))
        .stdout(Stdio::piped())
        .spawn()?;

    let cat_output = cat_file.wait_with_output()?;
    let rev_status = rev_list.wait()?;

    if !rev_status.success() || !cat_output.status.success() {
        return Err(VaultError::Protocol(format!(
            "failed to inspect uncompressed objects for ref: {src_ref}"
        )));
    }

    Ok(cat_output.stdout)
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
    let mut unpack = Command::new("git")
        .args(["unpack-objects", "-q"])
        .stdin(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = unpack.stdin.take() {
        stdin.write_all(pack_bytes)?;
    }

    let status = unpack.wait()?;
    if !status.success() {
        return Err(VaultError::Protocol("git unpack-objects failed".into()));
    }

    Ok(())
}
