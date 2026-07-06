## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.
## 2024-05-18 - Optimize Process Scanning
**Learning:** In tight polling loops like `Process32FirstW`, using `std::string` allocations and `WideCharToMultiByte` conversions for every process drastically increases latency and overhead.
**Action:** Use static `const wchar_t*` arrays and zero-allocation case-insensitive comparisons like `_wcsicmp` for process name matching.
