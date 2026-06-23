## 2024-06-23 - Explicit Color-Coding for CLI Visual Hierarchy
**Learning:** In terminal environments, relying solely on text (e.g., "[on ]" vs "[off]") creates visual clutter and requires more cognitive effort to parse. Using explicit color coding for boolean states significantly improves scannability.
**Action:** Always utilize the existing `argus::ConsoleFormat::PrintColored` utility to color-code critical state indicators (Green for ON, Dim for OFF) in CLI outputs to reduce cognitive strain.
