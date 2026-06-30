## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.
## 2024-06-30 - Avoid String Allocations in Tight Polling Loops
**Learning:** `WideCharToMultiByte` combined with `std::string` allocations inside tight polling loops (e.g., `Process32FirstW` loops) causes massive CPU overhead and memory churn. This anti-pattern should be avoided, especially in high-frequency monitoring code.
**Action:** Use pre-allocated `std::wstring` or `const wchar_t*` and `_wcsicmp` for zero-allocation, case-insensitive string comparisons against wide string process names from OS structs instead of converting everything to multibyte UTF-8 for comparison.
