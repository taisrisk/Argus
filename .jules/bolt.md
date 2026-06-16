## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.

## 2024-05-19 - Zero-Allocation Process Scanning
**Learning:** Polling Windows processes via `CreateToolhelp32Snapshot` and `Process32NextW` inside tight loops (100ms) can cause severe CPU churn if every process name is converted from `wchar_t*` to UTF-8 `std::string` for comparison.
**Action:** Use `static const std::vector<std::wstring>` to hold expected process names and execute a zero-allocation, case-insensitive comparison using `_wcsicmp(pe32.szExeFile, browser.c_str())`. Only perform UTF-8 conversions *after* a match is found.
