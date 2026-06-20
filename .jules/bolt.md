## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.

## 2024-05-18 - String Allocations in High-Frequency Loops
**Learning:** In tight polling loops (e.g., scanning processes via `Process32FirstW` every 100ms), calling `WideCharToMultiByte` to convert wide strings to UTF-8 `std::string` objects for comparison causes severe allocation overhead. Memory allocation and case conversion (e.g., `std::transform(tolower)`) on thousands of elements per second leads to measurable CPU spikes.
**Action:** Use zero-allocation, case-insensitive string comparisons (e.g., `_wcsicmp`) directly on the native wide strings (`wchar_t*`) against statically defined arrays. Only perform string conversions on the "cold path" (when a new match is discovered and needs to be logged).
