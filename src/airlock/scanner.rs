use crate::error::VaultError;

pub struct SecretScanner {
    blocked_markers: [&'static [u8]; 6],
}

impl SecretScanner {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            blocked_markers: [
                concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----").as_bytes(),
                concat!("-----BEGIN ", "RSA PRIVATE KEY-----").as_bytes(),
                concat!("-----BEGIN ", "PRIVATE KEY-----").as_bytes(),
                concat!("AK", "IA").as_bytes(), // AWS Access Key prefix
                concat!("gh", "p_").as_bytes(), // GitHub Personal Access Token prefix
                concat!("AWS_SECRET_", "ACCESS_KEY=").as_bytes(),
            ],
        }
    }

    pub fn inspect(&self, payload: &[u8]) -> Result<(), VaultError> {
        for marker in &self.blocked_markers {
            if payload
                .windows(marker.len())
                .any(|window| window == *marker)
            {
                let label = String::from_utf8_lossy(marker);
                return Err(VaultError::SecretDetected(format!(
                    "blocked sensitive pattern: {label}"
                )));
            }
        }
        Ok(())
    }
}
