## 2024-05-24 - Fix insecure PRNG (rand) used for file neutralization
**Vulnerability:** Found `rand()` being used to generate data to neutralize/corrupt files before exfiltration in `core/credential_monitor.cpp` and `core/file_neutralizer.cpp`.
**Learning:** `rand()` generates predictable data. If an attacker can predict the PRNG state or the contents of the corrupted file, they might reverse the neutralization process and recover the credentials.
**Prevention:** Use a cryptographically secure pseudo-random number generator (CSPRNG) like `BCryptGenRandom` on Windows. Always zero-initialize the buffers as a fallback, and fail securely if PRNG generation fails to prevent fail-open scenarios where predictable/zeroed data is used.
