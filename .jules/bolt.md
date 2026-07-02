## 2024-05-24 - Zero-allocation Process Iteration Optimization
**Learning:** In Windows process monitoring logic, converting `wchar_t*` process names (`szExeFile` from `PROCESSENTRY32W`) to UTF-8 `std::string` using `WideCharToMultiByte` inside tight polling loops introduces significant allocation and system call overhead.
**Action:** When scanning processes in tight loops, keep target process names as `static const wchar_t*` arrays and compare them directly using `_wcsicmp` to achieve zero-allocation, case-insensitive string matching.
