## 2024-07-02 - Cryptographically Secure Random Number Generation

**Vulnerability:** Weak, predictable random number generation used for cryptographic purposes (session IDs, file neutralization junk data). Specifically, `rand() % 256` and `std::mt19937` seeded with `std::random_device` were used.

**Learning:** This existed because standard C++ libraries provide convenient PRNGs, but they are not cryptographically secure. `rand()` is easily guessable, and `std::mt19937` outputs can be predicted after observing a sufficient number of generated values, leading to potential session hijacking or predictable forensic markers. Additionally, any implementation using secure APIs must properly handle errors and fail closed to avoid using zero-initialized buffers, which creates fail-open vulnerabilities (Information Disclosure).

**Prevention:** Always use OS-provided cryptographically secure random number generation (CSPRNG) APIs, such as `BCryptGenRandom` from the CNG (Cryptography API: Next Generation) on Windows. Ensure the buffer is zero-initialized prior to the call and strictly check the return value using `< 0` or `NT_SUCCESS` macros to handle potential generation failures securely.
