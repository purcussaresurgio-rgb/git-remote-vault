# git-remote-vault

**Zero-trust cryptographic remote helper and secret-scanning airlock for Git.**

`git-remote-vault` intercepts standard `git push`, `git pull`, and `git clone` operations, scans outbound payloads for accidental secrets or PII, signs commits with Ed25519, and encrypts packfiles using XChaCha20-Poly1305 AEAD before they ever touch a remote server. Any standard Git host (GitHub, GitLab, Gitea, or a bare SSH server) becomes a zero-knowledge storage vault—the hosting provider only ever sees authenticated ciphertext.

---

## Installation

### Option 1: Install via Cargo (Recommended for Rust Users)
```bash
cargo install --git https://github.com
```

### Option 2: Download Prebuilt Binary (Linux & macOS)
Download the latest binary and `.sha256` checksum for your platform from the [GitHub Releases](https://github.com) page:
```bash
chmod +x git-remote-vault-*
mkdir -p ~/.local/bin
mv git-remote-vault-* ~/.local/bin/git-remote-vault
```

---

## Quick Start

### 1. Initialize & Verify Your Vault Identity
```bash
git-remote-vault init
git-remote-vault doctor
git-remote-vault backup   # Save your BLAKE3-checksummed recovery code offline
```

### 2. Configure a Zero-Knowledge Vault Remote
Point any Git remote URL at the `vault::` protocol handler:
```bash
git remote add vault vault::git@github.com:username/encrypted-repo.git
git push -u vault main
```

### 3. Multi-Collaborator Team Sharing (`v0.2.0`)
Collaborators share repositories via X25519 envelope encryption without sharing master recovery keys:
```bash
# Teammate prints their shareable X25519 public key:
git-remote-vault pubkey

# Repository owner authorizes the teammate's public key:
git-remote-vault share vault::git@github.com:org/team-vault.git vault:x25519:<PUBKEY>

# Teammate clones and collaborates normally:
git clone vault::git@github.com:org/team-vault.git

# Revoke a collaborator and automatically rotate the repository Data Encryption Key (DEK):
git-remote-vault revoke vault::git@github.com:org/team-vault.git vault:x25519:<PUBKEY>
```

### 4. Custom Airlock Policy Rules (`.vaultpolicy`)
Generate a starter policy file in any repository to add custom secret prefixes (`block:`) or allowlist known-safe test fixtures (`allow:`):
```bash
git-remote-vault policy-init
```
Example `.vaultpolicy`:
```text
# Reject internal company secret prefixes before encryption:
block: corp_live_
block: postgres://

# Allowlist known-safe dummy documentation fixtures:
allow: AKIAIOSFODNN7EXAMPLE
```

### 5. Disaster Recovery on a New Machine
```bash
git-remote-vault restore <RECOVERY_CODE>
git clone vault::git@github.com:username/encrypted-repo.git
```

---

## Core Security Architecture

### 1. Compile-Time Typestate Pipeline
The outbound pipeline is enforced at compile time using Rust's type system (`Raw -> Scanned -> Signed -> Encrypted`):
* **Airlock Inspection (`Raw` → `Scanned`):** Every staged payload is scanned against built-in and `.vaultpolicy` patterns before cryptographic sealing is permitted.
* **Authenticity (`Scanned` → `Signed`):** Verified payloads are signed with an Ed25519 signing key, binding author identity to the packfile digest.
* **Confidentiality (`Signed` → `Encrypted`):** Signed payloads are encrypted with **XChaCha20-Poly1305 AEAD**, embedding the signature as Associated Authenticated Data (AAD) so ciphertext and metadata cannot be tampered with independently.
* **Multi-Collaborator Envelope Encryption:** Shared vaults wrap a per-repository 32-byte DEK via ephemeral X25519 Diffie-Hellman key exchange for each authorized recipient in `.vault-recipients`, while preserving seamless fallback for single-user vaults.

### 2. Memory Safety & Zero-Panic Guarantees
* **`#![forbid(unsafe_code)]`:** Eliminates memory corruption vulnerabilities across the entire crate.
* **Strict Panic Prohibition:** Built with `--deny=clippy::unwrap_used`, `--deny=clippy::expect_used`, and `--deny=clippy::panic` to ensure clean error handling on malformed or hostile remote payloads.
* **Automatic Key Zeroization:** Cryptographic key material implements `Zeroize` so secrets are scrubbed from RAM immediately after drop.

### 3. Verification Suite
```bash
cargo test
```
Runs 10 automated unit and end-to-end integration tests covering secret-leak rejection, typestate roundtrips, zero-knowledge remote storage, multi-collaborator sharing/revocation with DEK rotation, custom `.vaultpolicy` rules, disaster recovery (`backup`/`restore`), and hostile remote tamper detection.
