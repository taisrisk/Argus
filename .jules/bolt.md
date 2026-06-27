## 2023-10-24 - Process Scanning Bottleneck
**Learning:** Process monitoring loops often scan hundreds of processes every 100ms. An O(N^2) comparison using std::find against last seen processes becomes a severe bottleneck (thousands of comparisons per cycle).
**Action:** Always prefer maintaining sorted states (O(N log N) or O(N)) when dealing with repetitive set comparisons like process diffing. Using `std::set_difference` and `std::move` drastically reduces CPU usage for high-frequency polling.
## 2023-10-25 - WideToUtf8 Hallucination Context
**Learning:** During code reviews or automated verification, mock reviewers might hallucinate that `WideToUtf8` is not defined or is an undeclared dependency, even if the static function is literally declared at the top of the file.
**Action:** Before assuming an automated reviewer is correct about a missing function, always manually grep the file to verify its existence (e.g., `static std::string WideToUtf8`).
