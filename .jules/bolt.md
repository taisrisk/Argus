## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.
## 2024-05-24 - Avoiding String Allocations in Process Polling Loops
**Learning:** In tight Windows API polling loops like `Process32NextW`, calling `WideCharToMultiByte` and allocating `std::string` instances for every process on the system is highly inefficient. It causes tens of thousands of unnecessary allocations and system calls per second.
**Action:** When searching for specific processes in a snapshot, keep target names as `static const wchar_t*` constants. Use the zero-allocation `_wcsicmp` directly against `pe32.szExeFile` to do case-insensitive wide string matching, only performing expensive conversions if a match is actually found.
