# Roadmap: v0.2.0 Multi-Collaborator & Hardware Key Support

## 1. Envelope Encryption for Teams (`X25519` Key Wrapping)
* **Per-Repository Data Encryption Key (DEK):** Generate a random 32-byte `XChaCha20-Poly1305` DEK per repository instead of encrypting packfiles directly with the user's master key.
* **Authorized Recipient Manifest (`.vault-keys`):** Wrap the repository DEK individually for each collaborator's `X25519` public key (`did:key`), allowing instant teammate onboarding and key rotation without sharing master recovery codes.

## 2. Hardware & SSH Agent Integration
* **SSH-Agent Signing:** Support delegating Ed25519 packfile signatures to `ssh-agent` or hardware security keys (YubiKey / FIDO2) so private signing keys never touch disk.
* **OS Keyring Backend:** Optional integration with macOS Keychain and Linux Secret Service (`libsecret`) alongside `0600` file keystores.

## 3. Custom Airlock Policy Rules
* **`.vaultignore` / Custom Regex Rules:** Allow repositories to define project-specific secret patterns or allowlisted test fixtures in a signed policy file.
