## 2024-07-08 - Weak PRNG for Session IDs
**Vulnerability:** Used weak `std::mt19937` to generate session IDs, allowing potential prediction of tokens.
**Learning:** Standard C++ PRNGs are not cryptographically secure and should not be used for security-sensitive tokens.
**Prevention:** Always use cryptographically secure OS APIs like `BCryptGenRandom` on Windows and ensure the system fails closed securely on RNG failure.
