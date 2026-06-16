## 2024-06-16 - Weak Random Number Generator
**Vulnerability:** Weak PRNG used for generating forensic marker corruption
**Learning:** Usage of `rand()` makes the pseudo-random stream predictable, meaning an attacker could reverse the forensic marker logic.
**Prevention:** Use a better statistical PRNG like `std::mt19937` combined with `std::random_device` for data obfuscation. Note: `std::mt19937` is NOT a cryptographically secure PRNG (CSPRNG) and should never be used for generating cryptographic keys or nonces. For cryptographic purposes, OS-specific APIs like `BCryptGenRandom` must be used.
