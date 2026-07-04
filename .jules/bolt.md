## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.

## 2024-07-04 - Process Scanning String Allocation
**Learning:** In tight polling loops checking processes (e.g., `Process32FirstW`), converting `PROCESSENTRY32W::szExeFile` (a `wchar_t*`) to a `std::string` using `WideCharToMultiByte` inside the loop allocates memory for every scanned process. This creates a severe performance bottleneck.
**Action:** Use zero-allocation methods. Replace UTF-8 `std::string` collections with `static const wchar_t*` arrays and use `_wcsicmp` for case-insensitive comparisons directly against the wide strings provided by the OS.
