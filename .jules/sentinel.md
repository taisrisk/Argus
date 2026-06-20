## 2024-05-24 - Fix Insecure Randomness and Potential Info Disclosure
**Vulnerability:** The application used `rand()` to generate random bytes for neutralizing sensitive files and buffers. The buffers used for storing these random bytes were not zero-initialized.
**Learning:** `rand()` is not cryptographically secure, and an attacker might predict the neutralizing sequence. Uninitialized buffers can leak sensitive data from previous memory allocations if the PRNG operation silently fails.
**Prevention:** Always use cryptographically secure OS-provided APIs like `CryptGenRandom` on Windows, and zero-initialize buffers before generating random bytes to ensure safe failure.
