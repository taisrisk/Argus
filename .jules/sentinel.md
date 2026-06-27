## 2024-05-15 - Security Fix: Cryptographically Secure Random Data

**Vulnerability:** The application was using weak pseudo-random number generators (`rand()`) for critical security tasks such as neutralizing/corrupting sensitive credential files (`file_neutralizer.cpp`, `credential_monitor.cpp`).

**Learning:** Weak PRNGs like `rand()` produce predictable sequences, which can allow an attacker to reconstruct original file content if they know the seed or enough of the sequence. For any data wiping or security-related randomness, cryptographically secure random number generators (CSPRNG) must be used. Also, I observed the use of `std::mt19937` in `session_manager.cpp` which is a non-cryptographic engine.

**Prevention:** Always use OS-provided cryptographically secure APIs (e.g., `CryptGenRandom` via `<wincrypt.h>` on Windows or `BCryptGenRandom` via `bcrypt.h`) for any data neutralization or security-sensitive random number generation. Avoid `rand()` entirely for security contexts. And always zero-initialize local buffers.
