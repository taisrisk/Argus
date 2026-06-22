## 2024-06-22 - Fix weak PRNG in data neutralization and session generation
**Vulnerability:** Found `rand() % 256` used for data neutralization and `std::mt19937` used for session ID generation. Both are non-cryptographic PRNGs, which could lead to Information Disclosure (CWE-200) or predictable session IDs.
**Learning:** Security-sensitive random number generation or data neutralization must avoid weak PRNGs. Furthermore, local buffers should be zero-initialized to avoid leaking memory contents if the PRNG silently fails.
**Prevention:** Use OS-provided cryptographically secure APIs (e.g., `CryptGenRandom` via `<wincrypt.h>` on Windows) and ensure buffers are zero-initialized (e.g. `char buffer[1024] = {0};`).
