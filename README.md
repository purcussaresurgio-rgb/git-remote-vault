# git-remote-vault

[![Security & Build CI](https://github.com)](https://github.com)

**Zero-knowledge, client-side encrypted Git remote helper written in Rust.**

`git-remote-vault` turns any standard Git hosting provider (GitHub, GitLab, Gitea, or a bare SSH server) into a blind, zero-trust storage backend. Every object is scanned for leaked secrets, signed with a persistent `did:key:ed25519` identity, and sealed with `XChaCha20-Poly1305` authenticated encryption before leaving your machine.

---

## Architecture: Compile-Time Typestate Airlock

To eliminate the risk of accidentally pushing unencrypted or unverified data during future refactors, the core pipeline is enforced by Rust's type system:

```text
  git push vault main
         │
         ▼
  ┌──────────────┐   Scans uncompressed blobs for AWS keys,
  │ Packfile<Raw>│──► private SSH/PEM keys, and GitHub tokens
  └──────┬───────┘
         ▼
  ┌──────────────────┐   Signs packfile digest with persistent
  │ Packfile<Scanned>│──► Ed25519 identity (did:key:ed25519)
  └──────┬───────────┘
         ▼
  ┌─────────────────┐   Encrypts payload + branch metadata with
  │ Packfile<Signed>│──► XChaCha20-Poly1305 & keyed BLAKE3 IDs
  └──────┬──────────┘
         ▼
  ┌────────────────────┐   Uploads opaque blobs over standard Git
  │ Packfile<Encrypted>│──► (<32-hex>.vault, .sig, .head)
  └────────────────────┘
```

Uncompressed plaintext buffers and key material are scrubbed from memory immediately after use via `zeroize`.

---

## 60-Second Quickstart

### 1. Install
```bash
cargo install --path .
```
*(Ensure `~/.cargo/bin` or `~/.local/bin` is in your `PATH`.)*

### 2. Initialize Your Cryptographic Identity
```bash
git-remote-vault init
git-remote-vault doctor
```
Run `git-remote-vault backup` immediately afterward to print your BLAKE3-checksummed offline recovery code.

### 3. Push an Encrypted Repository
Create an empty repository on GitHub/GitLab, prefix its URL with `vault::`, and use standard Git commands:
```bash
git remote add vault vault::git@github.com:YOUR_USERNAME/YOUR_REPO.git
git push -u vault main
```

### 4. Clone & Decrypt Anywhere
```bash
git-remote-vault restore <YOUR_RECOVERY_CODE>
git clone vault::git@github.com:YOUR_USERNAME/YOUR_REPO.git
```

---

## Threat Model

| Threat | Protected? | How It Works |
| :--- | :---: | :--- |
| **Cloud provider breach / rogue admin** | Yes | Host stores only `XChaCha20-Poly1305` ciphertext; file trees, code, and commit messages never leave your machine in plaintext. |
| **Accidental secret / API key commit** | Yes | Pre-compression airlock scans raw Git objects and aborts `git push` if private keys or tokens are detected. |
| **Server-side tampering / MITM** | Yes | Poly1305 authentication tags and `Ed25519` signatures reject any modified or injected packfile on fetch. |
| **Branch name metadata leakage** | Yes | Remote filenames use keyed `BLAKE3` hashes; branch names and commit OIDs are encrypted inside `.head`. |
| **Compromised local machine** | No | Cannot protect files or `~/.config/git-remote-vault/identity.key` if an attacker already controls your unlocked endpoint. |

---

## License

MIT License — see [LICENSE](LICENSE).
