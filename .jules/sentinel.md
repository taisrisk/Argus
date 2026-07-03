## 2024-05-18 - Cryptographically Insecure PRNG Usage

**Vulnerability:** The application used `rand()` and `std::mt19937` to generate random bytes for neutralizing malicious files and creating session tokens. These weak PRNGs are predictable, which could allow attackers to reverse file neutralization or guess session tokens. Additionally, there was a risk of fail-open behavior.

**Learning:** Weak PRNGs like `rand()` and `std::mt19937` are insecure and should not be used for security-sensitive operations. Security-sensitive buffer initializations also require a secure fallback to fail closed.

**Prevention:** Use a cryptographically secure pseudorandom number generator (CSPRNG) like `BCryptGenRandom` from the CNG API for any security-related random generation. Furthermore, when the CSPRNG function fails, securely abort the operation (fail closed) to avoid using predictable, zero-initialized buffers.
