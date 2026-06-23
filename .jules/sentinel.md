## 2023-10-24 - Weak PRNG Usage for Security Functions
**Vulnerability:** Found insecure random number generation using `rand() % 256` for file data neutralization and `std::mt19937` for session ID generation.
**Learning:** These weak PRNGs can be predicted and must not be used for security-sensitive operations (e.g., random noise creation or session tokens). Furthermore, buffers were uninitialized prior to RNG calls, potentially causing information disclosure if the RNG fails.
**Prevention:** Always use OS-provided cryptographically secure APIs (`CryptGenRandom` via `<wincrypt.h>`) for sensitive random number generation. Additionally, always zero-initialize local buffers (e.g., `char buffer[1024] = {0};`) to fail safely and prevent information leakage.
