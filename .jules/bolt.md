## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.

## $(date +%Y-%m-%d) - Zero-Allocation Polling Loop
**Learning:** In tight Windows Native API polling loops (e.g., Process32FirstW every 100ms), standard library string operations (allocation, WideCharToMultiByte, tolower) become massive N-multiplier bottlenecks when applied to every system entity instead of just targeted events.
**Action:** Use static standard wide-string collections (std::wstring) and case-insensitive API functions (_wcsicmp) to shift expensive conversions entirely out of the loop and into the success branch for zero-allocation process scanning.
