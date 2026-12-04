use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error during git-remote communication: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid git-remote protocol command: {0}")]
    Protocol(String),

    #[error("Secret or PII detected in staged payload: {0}")]
    SecretDetected(String),

    #[error("Cryptographic operation failed: {0}")]
    Crypto(String),
}
