## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.
## 2024-05-18 - String Conversion Bottlenecks in Process Polling
**Learning:** Using `WideCharToMultiByte` and allocating `std::string` inside tight loops (like `Process32NextW` which runs every 100ms across hundreds of processes) causes massive heap fragmentation and CPU overhead.
**Action:** When scanning Windows processes, avoid string allocations entirely. Use static `const wchar_t*` collections and zero-allocation case-insensitive comparisons like `_wcsicmp`. Reserve string allocations solely for the "cold path" (when a new process is actually detected and needs logging).
