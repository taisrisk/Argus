
## 2024-06-25 - Prevented weak PRNG predictability in file neutralization
**Vulnerability:** Weak PRNG (`rand()`) used for data neutralization during credential staging prevention. Buffers used to overwrite sensitive files were improperly seeded and filled with predictable values, and weren't zero-initialized.
**Learning:** Overwriting sensitive information with weakly randomized data is ineffective. If the random generation fails, it leaves uninitialized memory artifacts, leading to potential info disclosure. Predictable overrides could also allow attackers to reverse the "neutralization".
**Prevention:** Always use OS-provided cryptographically secure APIs (e.g., `CryptGenRandom` on Windows) for security-sensitive data masking. Always zero-initialize local buffers prior to RNG population to avoid uninitialized memory disclosure on failure.
