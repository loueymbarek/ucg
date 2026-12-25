# ADR-0028: signing keys are encrypted files

Status: accepted, 25 December 2026. Decides "Signing-key storage" of section 14 of the book for small installations.

**Encrypted, always.** A signing key without encryption is refused, so that nobody forgets it.

**AES-256-GCM with a key from PBKDF2-SHA-256, 600,000 rounds.** Both are in the standard library of Go. Argon2 is
better against guessing, but needs another library. A passphrase has at least 16 characters, and the server's one is random.

**Our own small file format**, because the standard one (PKCS#8 with PBES2) has no check against changes in Go, and lets the
file choose weak numbers. The first byte names the version, and the version fixes the methods.

**The server reads its passphrase from another file**, because it must restart without a person. This protects copies and
backups, not a server that an attacker controls.

**Later:** a vault or a hardware module for larger installations.
