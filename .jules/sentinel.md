## 2024-05-18 - Replacing Weak PRNG with BCryptGenRandom

**Vulnerability:** The codebase was using the weak, predictable `rand() % 256` function to generate "junk" data used to wipe sensitive files during neutralization, creating an Information Disclosure risk.

**Learning:** This existed because `rand()` is a quick standard library function, often misused for security contexts where a cryptographically secure pseudo-random number generator (CSPRNG) is required to ensure data unpredictability. The initial fallback logic also incorrectly threw exceptions across thread boundaries (DoS risk).

**Prevention:** Always use secure OS APIs like `BCryptGenRandom` for security-sensitive data generation, ensure MSVC linking via `#pragma comment(lib, "bcrypt.lib")`, and handle RNG failures gracefully by failing closed (e.g., aborting the file wipe and returning early) rather than crashing the background thread or continuing with a weak/predictable fallback.
