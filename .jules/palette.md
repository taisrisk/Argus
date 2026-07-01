## 2024-07-01 - CLI Visual Hierarchy in Argus
**Learning:** For a C++ CLI application with multiple configurable states, relying on plain text output (e.g., standard `std::cout`) creates cognitive overload and poor scannability.
**Action:** Utilize the existing `argus::ConsoleFormat::PrintColored` API (or equivalent) to explicitly color-code boolean states (e.g., Green for ON, Dim for OFF) and critical titles, dramatically improving visual parsing speed.
