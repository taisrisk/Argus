## 2024-05-18 - Fix weak PRNG in file neutralization
**Vulnerability:** The application used `rand() % 256` to generate "junk" bytes when neutering/overwriting credential files in `core/credential_monitor.cpp` and `core/file_neutralizer.cpp`. The buffer was also uninitialized.
**Learning:** `rand()` is cryptographically insecure and predictable. Uninitialized buffers can leak sensitive data if RNG generation fails (fail-open).
**Prevention:** Always use cryptographically secure PRNGs (like `BCryptGenRandom` on Windows) for security operations. Zero-initialize buffers (`= {0}`) and ensure operations fail closed securely (e.g., returning early or closing handles) if RNG generation fails.
