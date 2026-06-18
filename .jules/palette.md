## 2026-06-18 - CLI Visual Hierarchy and Scannability
**Learning:** Terminal outputs with dense information can cause cognitive strain. Explicitly color-coding binary states (like ON/OFF) and establishing visual hierarchy for titles drastically improves user scannability.
**Action:** Used `argus::ConsoleFormat::PrintColoredLine` to color-code configuration toggles (Green for ON, Dim for OFF) and emphasized the main title in Cyan, making the interactive startup screen immediately readable.
