## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.
## 2024-05-24 - Tight Polling Loop String Bottlenecks
**Learning:** Benchmarking identified that `WideCharToMultiByte` conversions and `std::string` allocations within 100ms tight polling loops (`Process32FirstW`/`NextW`) create massive CPU overhead.
**Action:** When scanning Windows processes via `wExeName`, completely avoid `std::string` copies and allocations. Use a static array/vector of `std::wstring` and perform zero-allocation case-insensitive comparisons using `_wcsicmp`.
