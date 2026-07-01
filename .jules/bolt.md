## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.
## 2026-07-01 - Zero-Allocation Process Scanning
**Learning:** When scanning Windows processes in tight polling loops (e.g., using Process32FirstW), avoid WideCharToMultiByte conversions and std::string allocations for each process. Using these operations introduces unnecessary latency and memory churn.
**Action:** Instead, use static std::wstring or const wchar_t* collections and _wcsicmp for zero-allocation case-insensitive comparisons.
