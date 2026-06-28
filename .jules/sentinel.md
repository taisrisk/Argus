## 2024-05-18 - Insecure PRNG Usage in Session Manager
**Vulnerability:** Weak, non-cryptographic PRNG (`std::mt19937`) was used to generate security-critical session identifiers in `core/session_manager.cpp`.
**Learning:** This vulnerability existed because the standard library random generation tools were used instead of OS-provided cryptographically secure APIs, leading to predictable session IDs.
**Prevention:** Always use OS-provided cryptographically secure APIs (e.g., `CryptGenRandom` on Windows) for generating random numbers used in security contexts. Furthermore, remember to zero-initialize local buffers (e.g., `BYTE buffer[4] = {0};`) to prevent Information Disclosure if the RNG silently fails.
