# ARGUS Phase 3.1: Zero-Latency User-Mode Architecture

**Real-time, zero-latency browser credential protection for Windows.**

## What It Does

Detects and stops credential stealers instantaneously before they can extract passwords, cookies, or encryption keys. Utilizes an advanced zero-polling ETW (Event Tracing for Windows) architecture combined with Native API execution and SIMD-accelerated memory scanning to paralyze malicious processes in under 1ms.

## Key Features

- **Zero-Latency ETW Detection**: Absolute real-time monitoring via Event Tracing for Windows (ETW), completely eliminating slow `Sleep` polling loops.
- **NTAPI Executioner**: Uses undocumented, micro-kernel functions (`NtSuspendProcess`, `NtTerminateProcess`) to atomically freeze threats before they execute their next instruction.
- **Bitwise Signal Correlator**: Replaces arbitrary float-based risk scoring with deterministic Bitwise State Machines (`FLAG_UNTRUSTED_PID`, `FLAG_SENSITIVE_HANDLE`) for instantaneous Micro-Windowing correlations.
- **SIMD AVX2 Pattern Scanning**: Parses file patterns and memory using `_mm256i` AVX2/SSE2 instructions, comparing 32 bytes concurrently instead of slow byte-by-byte iteration.
- **Thread Escalation**: Deploys `REALTIME_PRIORITY_CLASS` with `THREAD_PRIORITY_TIME_CRITICAL` so Argus reacts *before* the malware processes intercepted data.
- **Multi-Browser Support**: Chrome, Edge, Brave, Firefox, Vivaldi, Opera, and more.
- **Local-Only**: No network, cloud, or telemetry.

## How It Works

**Instant Paralysis (Micro-Windowing)**: When an untrusted process opens a handle to a high-value file (e.g., `Login Data`), Argus instantly triggers atomic thread suspension through `NtSuspendProcess`. While the process is frozen, Argus utilizes SIMD-accelerated fingerprinting and correlation logic to determine if the activity is a credential stealer.

- Single Signal (Safe): Monitored
- Untrusted PID + Sensitive Handle Access: Instant atomic suspension (Micro-Windowing)
- Multi-Signal Corroboration: Silent execution via `NtTerminateProcess`

**Process Classes**:
- `BROWSER_CORE`: Main browser executables
- `BROWSER_SERVICE`: Browser services (updaters, elevation_service)
- `UNKNOWN_THIRD_PARTY`: Unrecognized processes → treated as threats

**Legitimate Browser Access** (automatically allowed):
- Browsers accessing their own profile files
- Sync operations, autofill, session restoration

## Setup

**Build**: `msbuild Argus.sln /p:Configuration=Debug /p:Platform=x64`  
**Run**: `x64\Debug\Argus.exe` (requires Administrator)

**Configure**: Edit `config/process_whitelist.json` to add trusted processes

```json
{
  "categories": {
    "browsers": {
      "processes": ["chrome.exe", "firefox.exe", "brave.exe"]
    }
  }
}
```

## Architecture

Multi-signal detection flow:
```
File Monitor ────┐
Handle Monitor ──┼──► Signal Correlator ──► Suspend ──► Classify ──► Verdict
Memory Detector ─┤
Temp Staging ────┘
```

---

**License**: MIT  
**Platform**: Windows 10/11 x64
