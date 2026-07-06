## 2024-06-15 - Fix Weak PRNG for Session IDs
**Vulnerability:** Weak pseudo-random number generator (`std::mt19937`) was used to generate session IDs.
**Learning:** `std::mt19937` is not cryptographically secure and can lead to predictable tokens, causing security flaws.
**Prevention:** Always use cryptographically secure random number generators (e.g., `BCryptGenRandom` or `std::random_device`) for generating sensitive values, and fail securely if generation fails.