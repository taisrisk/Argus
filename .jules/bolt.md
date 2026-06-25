## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.

## 2023-10-25 - WideCharToMultiByte Overhead in Tight Polling Loops
**Learning:** Polling loops (like `Process32FirstW`/`NextW`) executing hundreds of times every 100ms incur severe CPU overhead if they allocate strings or perform character conversions (e.g. `WideCharToMultiByte`) on every iteration.
**Action:** Use static collections of `std::wstring` or `const wchar_t*` and zero-allocation, case-insensitive comparisons like `_wcsicmp` for comparing Windows Native API string fields.
