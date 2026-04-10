# Ring0VulnAnalyzer 🛡️

![C++](https://img.shields.io/badge/Language-C%2B%2B%20%2F%20C-blue.svg)
![Platform](https://img.shields.io/badge/Platform-Windows%20Kernel%20(Ring%200)-lightgrey.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)

A Windows kernel-mode driver and user-mode diagnostic client designed to detect advanced rootkit activity, Direct Kernel Object Manipulation (DKOM), and suspicious memory patterns in loaded kernel modules.

![Console Scanner Output](Assets/console.png)

## 🔍 Core Features

The analyzer bypasses standard API calls (which can be easily hooked by rootkits) and directly parses internal kernel structures using safely acquired synchronization locks (`PsLoadedModuleResource`). 

Currently, it performs three primary heuristic checks:

1. **DKOM Detection (Hidden Modules)**
   - Validates the structural integrity of `PsLoadedModuleList`.
   - Checks `Flink`/`Blink` cross-links for anomalies (e.g., pointers outside kernel address space or broken doubly-linked list chains) commonly used by rootkits to hide their drivers.
2. **Kernel IAT Hooking Detection**
   - Parses the PE headers of every loaded driver in memory.
   - Resolves the Import Address Table (IAT).
   - Validates that every imported function thunk points to a legitimate, loaded kernel module (e.g., `ntoskrnl.exe`, `hal.dll`). It successfully flags malicious thunks redirected to non-paged pool memory or user-mode space (SMEP violations).
3. **W+X Section Analysis**
   - Scans PE section headers (`IMAGE_SECTION_HEADER`) for `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` characteristics, flagging dynamically allocated executable memory or poorly configured drivers.

## ⚙️ Architecture

* **Kernel Driver (`.sys`)**: Runs at IRQL `PASSIVE_LEVEL` / `APC_LEVEL`. Uses safe memory copy operations (`MmCopyMemory`) to prevent BSODs on discarded or paged-out memory. Caches the `ntoskrnl` base address for high-performance IAT validation.
* **User-Mode Client (`.exe`)**: Communicates with the driver via direct `DeviceIoControl` (IOCTL). Renders a CLI interface and calculates a system threat score.

## 🛠️ Build Instructions

### Prerequisites
* Visual Studio 2022
* Windows Driver Kit (WDK) for Windows 10/11

### Compilation
1. Open the `.sln` file in Visual Studio.
2. Select `Release` and `x64` configuration.
3. Build the Solution (`Ctrl+Shift+B`).
4. *Note: You may need to enable Test Signing on your target machine to load the driver without a verified EV certificate.*

## 🚀 Usage

**Warning:** This is a kernel-mode tool. Running it on your host machine can result in a BSOD if system state changes unexpectedly. **Always use a Virtual Machine.**

1. Enable Test Signing on the target VM:
   ```cmd
   bcdedit /set testsigning on
   ```
2. Reboot the VM.
3. Register and start the driver (as Administrator):
   ```cmd
   sc create Ring0VulnAnalyzer type= kernel binPath= "C:\path\to\Ring0VulnAnalyzer.sys"
   sc start Ring0VulnAnalyzer
   ```
4. Run the user-mode client:
   ```cmd
   client.exe
   ```
## 🐛 WinDbg & Troubleshooting

During development, aggressive scanning of loaded modules triggered a `PAGE_FAULT_IN_NONPAGED_AREA` (Bug Check 0x50) BSOD. 

This occurred because the driver attempted to read paged-out memory segments while parsing PE headers. Analyzed the memory dump in WinDbg and fixed the issue by implementing safe memory probing using `MmCopyMemory` inside an exception handler (`__try / __except`).

![WinDbg Setup](Assets/windbg1.png)

![WinDbg Trace](Assets/windbg2.png)

![WinDbg Fix](Assets/windbg3.png)


## 📜 Disclaimer
This project is developed for educational and portfolio purposes to demonstrate kernel-mode programming, memory management, and defensive security concepts. Do not use on production systems.
