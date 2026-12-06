# git-remote-vault

**Zero-trust cryptographic remote helper and secret-scanning airlock for Git.**

`git-remote-vault` intercepts standard `git push`, `git pull`, and `git clone` operations, scans outbound payloads for accidental secrets or PII, signs commits with Ed25519, and encrypts packfiles using ChaCha20-Poly1305 AEAD before they ever touch a remote server. Any standard Git host (GitHub, GitLab, Gitea, or a bare SSH server) becomes a zero-knowledge storage vault—the hosting provider only ever sees authenticated ciphertext.

---

## Core Security Architecture

### 1. Compile-Time Typestate Pipeline
The outbound pipeline is enforced at compile time using Rust's type system (`Raw -> Scanned -> Signed -> Encrypted`):
* **Airlock Inspection (`Raw` → `Scanned`):** Every staged payload is scanned against sensitive token and PII patterns before cryptographic sealing is permitted.
* **Authenticity (`Scanned` → `Signed`):** Verified payloads are signed with an Ed25519 signing key, binding author identity to the packfile digest.
* **Confidentiality (`Signed` → `Encrypted`):** Signed payloads are encrypted with **ChaCha20-Poly1305 AEAD**, embedding the signature as Associated Authenticated Data (AAD) so ciphertext and metadata cannot be tampered with independently.

### 2. Memory Safety & Zero-Panic Guarantees
* **`#![forbid(unsafe_code)]`:** Eliminates memory corruption vulnerabilities across the entire crate.
* **Strict Panic Prohibition:** Built with `--deny=clippy::unwrap_used`, `--deny=clippy::expect_used`, and `--deny=clippy::panic` to ensure clean error handling on malformed or hostile remote payloads.
* **Automatic Key Zeroization:** Cryptographic key material implements `Zeroize` so secrets are scrubbed from RAM immediately after drop.

---

## Quick Start

### Build & Install
```bash
cargo build --release
cp target/release/git-remote-vault ~/.local/bin/
```

### Configure a Vault Remote
Point any Git remote URL at the `vault::` protocol handler:
```bash
git remote add vault vault::git@github.com:username/encrypted-repo.git
git push vault main
```

### Run the Cryptographic & Airlock Audit Suite
```bash
cargo test
```

The test suite verifies:
* Airlock rejection of leaked secret prefixes and credentials.
* Full typestate roundtrip encryption, signature verification, and decryption.
* Rejection of tampered ciphertext, modified signature AAD, and wrong decryption keys.
