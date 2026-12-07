# git-remote-vault

**Zero-knowledge, typestate-enforced Git remote helper written in pure Rust.**

`git-remote-vault` plugs into Git's native remote helper protocol (`vault::`) to scan, sign, and encrypt entire repositories client-side before anything leaves your machine. Remote servers (GitHub, GitLab, Gitea, or bare SSH servers) store only opaque `XChaCha20-Poly1305` ciphertext blobs, `Ed25519` signatures, and keyed `BLAKE3` branch slugs.

## Why It Exists (and When Not to Use It)

Standard Git hosts encrypt data in transit and at rest on disk, meaning the server operator retains plaintext access to your source code, commit messages, and branch names.

* **When to use it**: Stealth R&D, proprietary algorithms, security research, regulated/non-BAA environments, or personal sovereign backups ("life-as-code") stored on untrusted hosts.
* **When NOT to use it**: Standard collaborative projects that rely on server-side pull request diffs, web code browsing, server-side search, or cloud CI/CD triggers—all of which require the host to read plaintext code.

## Security Architecture

* **Compile-Time Typestate Airlock**: Enforces `Packfile<Raw>` -> `Packfile<Scanned>` -> `Packfile<Signed>` -> `Packfile<Encrypted>`. The compiler rejects any code path that attempts to seal or upload an unscanned or unsigned packfile.
* **Pre-Encryption Secret Airlock**: Decompresses Git blobs prior to encryption to block leaked credentials (`AKIA...`, private keys, tokens) and supports repo-level `.vaultpolicy` rules (`block:` / `allow:`) isolated from source code.
* **Zero-Knowledge Metadata**: Encrypts both packfiles and ref pointers (`<slug>.vault`, `<slug>.head`) with `XChaCha20-Poly1305` and replaces branch/tag names with keyed `BLAKE3` MAC slugs.
* **Multi-Collaborator Envelopes & Revocation**: Wraps the repository Data Encryption Key (DEK) per collaborator using `X25519` ECDH (`vault:v3:<ed25519>:<x25519>`), signs `.vault-recipients` with the owner's `Ed25519` key (with Trust-On-First-Use owner key pinning), and rotates the DEK across all active refs on `revoke`.
* **Hardware / `ssh-agent` Signing**: Zero-dependency OpenSSH agent protocol client over `SSH_AUTH_SOCK` supporting `ssh-ed25519` and FIDO2 `sk-ssh-ed25519@openssh.com` hardware keys.
* **Strict Memory & Panic Safety**: `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, and automatic `zeroize` on secret key material.

## Quickstart

```bash
# 1. Install from source
cargo install --path .

# 2. Initialize a software identity (or bind to an active ssh-agent / FIDO2 key)
git-remote-vault init
# git-remote-vault init --ssh-agent

# 3. Verify setup
git-remote-vault doctor

# 4. Push & clone transparently through any Git remote
git remote add vault vault::git@github.com:<user>/<repo>.git
git push -u vault main
git clone vault::git@github.com:<user>/<repo>.git
```

## CLI Reference

| Command | Description |
| :--- | :--- |
| `git-remote-vault init [--ssh-agent]` | Create a new software or `ssh-agent` hardware-backed identity (`0600`). |
| `git-remote-vault agent-status` | List `ssh-ed25519` and FIDO2 `sk-ssh-ed25519` keys in `SSH_AUTH_SOCK`. |
| `git-remote-vault pubkey` | Print your shareable `vault:v3:<ed25519>:<x25519>` collaborator key. |
| `git-remote-vault share <URL> <KEY>` | Authorize a collaborator key on a vault repository. |
| `git-remote-vault revoke <URL> <KEY>` | Revoke a collaborator, rotate the DEK, and re-encrypt all active refs. |
| `git-remote-vault policy-init` | Create a starter `.vaultpolicy` airlock configuration file. |
| `git-remote-vault backup` | Export a `BLAKE3`-checksummed offline recovery key. |
| `git-remote-vault restore <CODE>` | Restore a software identity from an offline recovery key. |
| `git-remote-vault doctor` | Audit keystore permissions, `ssh-agent` status, `PATH`, and `git`. |
