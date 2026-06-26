## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.

## 2023-10-25 - Zero-Allocation Scanning via _wcsicmp
**Learning:** In tight Windows polling loops (like scanning processes with `Process32FirstW`), converting `wchar_t*` names to `std::string` using `WideCharToMultiByte` creates significant allocation and conversion overhead. Since polling happens frequently (e.g., every 100ms), this degrades real-time responsiveness.
**Action:** When comparing known Windows process or file names against system API output, use pre-allocated static arrays of `std::wstring` and perform zero-allocation, case-insensitive comparisons directly on the wide characters using `_wcsicmp()`. Only convert to UTF-8 when absolutely necessary for event logging.
