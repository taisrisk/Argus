## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.

## 2026-06-17 - Zero-Allocation String Comparison in Polling Loops
**Learning:** High-frequency polling loops (e.g., iterating through Windows processes every 100ms) that convert strings from `std::wstring` (via `WideCharToMultiByte`) to `std::string` and perform allocations/transformations on *every* process cause immense overhead. This scales linearly with the number of processes.
**Action:** Use static arrays of `std::wstring` and case-insensitive native API functions like `_wcsicmp` to perform zero-allocation comparisons in tight loops, deferring string conversions only to when a hit actually occurs.
