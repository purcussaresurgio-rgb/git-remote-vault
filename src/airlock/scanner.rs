use std::fs;
use std::path::Path;
use crate::error::VaultError;

pub struct SecretScanner {
    builtin_markers: [&'static [u8]; 6],
    custom_blocks: Vec<Vec<u8>>,
    allowlist: Vec<Vec<u8>>,
}

impl Default for SecretScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretScanner {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            builtin_markers: [
                concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----").as_bytes(),
                concat!("-----BEGIN ", "RSA PRIVATE KEY-----").as_bytes(),
                concat!("-----BEGIN ", "PRIVATE KEY-----").as_bytes(),
                concat!("AK", "IA").as_bytes(),
                concat!("gh", "p_").as_bytes(),
                concat!("AWS_SECRET_", "ACCESS_KEY=").as_bytes(),
            ],
            custom_blocks: Vec::new(),
            allowlist: Vec::new(),
        }
    }

    /// Parses a `.vaultpolicy` string supporting `block: <pattern>` and `allow: <pattern>` directives.
    pub fn from_policy_str(policy_text: &str) -> Result<Self, VaultError> {
        let mut scanner = Self::new();

        for (line_idx, raw_line) in policy_text.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            if let Some(pattern) = trimmed.strip_prefix("block:") {
                let pat = pattern.trim();
                if pat.is_empty() {
                    return Err(VaultError::Protocol(format!(
                        ".vaultpolicy line {}: empty `block:` pattern",
                        line_idx + 1
                    )));
                }
                scanner.custom_blocks.push(pat.as_bytes().to_vec());
            } else if let Some(pattern) = trimmed.strip_prefix("allow:") {
                let pat = pattern.trim();
                if pat.is_empty() {
                    return Err(VaultError::Protocol(format!(
                        ".vaultpolicy line {}: empty `allow:` pattern",
                        line_idx + 1
                    )));
                }
                scanner.allowlist.push(pat.as_bytes().to_vec());
            } else {
                return Err(VaultError::Protocol(format!(
                    ".vaultpolicy line {}: expected `block:` or `allow:` directive",
                    line_idx + 1
                )));
            }
        }

        Ok(scanner)
    }

    /// Loads `.vaultpolicy` from the given directory if present, otherwise returns default rules.
    pub fn load_from_dir(dir: &Path) -> Result<Self, VaultError> {
        let policy_path = dir.join(".vaultpolicy");
        if !policy_path.exists() {
            return Ok(Self::new());
        }
        let content = fs::read_to_string(&policy_path)?;
        Self::from_policy_str(&content)
    }

    fn redact_allowlisted(&self, payload: &[u8], scrub_directives: bool) -> Vec<u8> {
        let mut buf = payload.to_vec();

        if scrub_directives {
            for directive in [b"block:".as_slice(), b"allow:".as_slice()] {
                let mut i = 0;
                while i + directive.len() <= buf.len() {
                    if &buf[i..i + directive.len()] == directive {
                        let end = buf[i..]
                            .iter()
                            .position(|&b| b == b'\n' || b == b'\0')
                            .map_or(buf.len(), |pos| i + pos);
                        buf.splice(i..end, std::iter::repeat_n(b' ', end - i));
                        i = end;
                    } else {
                        i += 1;
                    }
                }
            }
        }

        if self.allowlist.is_empty() {
            return buf;
        }
        for allowed in &self.allowlist {
            if allowed.is_empty() || buf.len() < allowed.len() {
                continue;
            }
            let mut i = 0;
            while i + allowed.len() <= buf.len() {
                if &buf[i..i + allowed.len()] == allowed.as_slice() {
                    buf.splice(i..i + allowed.len(), std::iter::repeat_n(b' ', allowed.len()));
                    i += allowed.len();
                } else {
                    i += 1;
                }
            }
        }
        buf
    }

    fn check_markers(&self, scrubbed: &[u8]) -> Result<(), VaultError> {
        for marker in &self.builtin_markers {
            if scrubbed
                .windows(marker.len())
                .any(|window| window == *marker)
            {
                let label = String::from_utf8_lossy(marker);
                return Err(VaultError::SecretDetected(format!(
                    "blocked sensitive pattern: {label}"
                )));
            }
        }

        for marker in &self.custom_blocks {
            if scrubbed
                .windows(marker.len())
                .any(|window| window == marker.as_slice())
            {
                let label = String::from_utf8_lossy(marker);
                return Err(VaultError::SecretDetected(format!(
                    "blocked custom policy pattern: {label}"
                )));
            }
        }

        Ok(())
    }

    pub fn inspect(&self, payload: &[u8]) -> Result<(), VaultError> {
        let scrubbed = self.redact_allowlisted(payload, false);
        self.check_markers(&scrubbed)
    }

    pub fn inspect_policy_blob(&self, payload: &[u8]) -> Result<(), VaultError> {
        let scrubbed = self.redact_allowlisted(payload, true);
        self.check_markers(&scrubbed)
    }
}
