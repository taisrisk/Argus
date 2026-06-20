## 2024-05-24 - Initial Review
**Learning:** Console output needs to use existing print functions, keeping UI minimal yet understandable. I need to observe how Argus prints boolean status currently and how it can be improved.
**Action:** Use ConsoleFormat::PrintColored for toggles in the CLI instead of standard print statements.

## 2024-05-24 - Color-coded CLI status indicators
**Learning:** In terminal UIs, relying strictly on text to convey boolean state (e.g., `[on ]` vs `[off]`) adds cognitive load for users scanning output.
**Action:** Always visually encode status text with explicit color variables. Use Green/Bright colors for active states and Dim/Gray colors for inactive states using the available color formatting tools (e.g., `ConsoleFormat::PrintColoredLine` with `ConsoleColor::Green` and `ConsoleColor::Dim`).
