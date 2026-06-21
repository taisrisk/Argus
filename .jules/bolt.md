## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.
## 2024-05-18 - String allocations in polling loops
**Learning:** Performing UTF-16 to UTF-8 string conversions and string allocations inside a tight Windows API process polling loop (`Process32FirstW/NextW`) causes a massive performance overhead.
**Action:** Replace `WideCharToMultiByte` and `std::string` transformations on the hot path with zero-allocation, case-insensitive wide character string comparisons like `_wcsicmp` against a `static const std::vector<std::wstring>`. Only allocate strings when a match is explicitly found and needed.
