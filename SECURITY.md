# Security Policy & Cryptographic Design

## Cryptographic Primitives
* **Authenticated Encryption:** `XChaCha20-Poly1305` (256-bit key, 192-bit extended random nonce per snapshot) via the `chacha20poly1305` crate.
* **Signatures & Decentralized Identity:** `Ed25519` (`ed25519-dalek`) formatted as `did:key:ed25519` (`z6Mk...`).
* **Hashing & Keyed Branch Obfuscation:** `BLAKE3` (`blake3` crate) for integrity digests, recovery code checksums, and keyed branch slug derivation.
* **Memory Hygiene:** Sensitive key buffers and uncompressed plaintext object payloads implement `Zeroize` / `ZeroizeOnDrop` (`zeroize` crate).

## Key Storage & Recovery
* Local identity material is stored in `~/.config/git-remote-vault/identity.key` with Unix permissions `0600`.
* Offline recovery codes encode the 64-byte root seed alongside a `BLAKE3` integrity tag. Anyone with this code can derive the signing and decryption keys.

## Reporting a Vulnerability
If you discover a cryptographic flaw, airlock bypass, or memory safety issue, please open a private security advisory on GitHub rather than a public issue.
