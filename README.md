# EDR Evasion Workshop Lab — Loaders

Clean implementations of the shellcode loader techniques from the workshop
**"Step-by-Step Malware Development: Evading EDR from Loaders to the Kernel"**
(DEF CON 34 / BSidesLV 2026).

The original workshop did not publish loader source code, so these loaders were
built from the published slides and reference notes, and validated against
**Elastic Defend in Detection mode** in an isolated lab environment.

> **Disclaimer** — For authorized security testing and educational use only.
> Run only inside isolated lab VMs that you own or have explicit permission to
> test. Do not use these techniques against systems you are not authorized to
> test.

## Repository Layout

```
.
├── loaders/
│   ├── config.conf                  # default config (local test payload)
│   ├── config-mscordacwks.conf      # 05_combined_loader + mscordacwks target
│   ├── config-havoc.conf            # 05_combined_loader + patched Havoc payload
│   ├── payloads/
│   │   ├── message.bin              # benign MessageBox x64 shellcode
│   │   └── calc.bin                 # benign WinExec("calc.exe") x64 shellcode
│   ├── 01_create_thread/            # VirtualAlloc → memcpy → VirtualProtect → CreateThread
│   ├── 02_module_stomping/          # Module stomping into a DLL export
│   ├── 03_stack_spoofing/           # Return-address spoofing via ntdll call r12 gadget
│   ├── 04_indirect_syscalls/        # Stack spoofing + indirect syscalls
│   └── 05_combined_loader/          # Stack spoofing + indirect syscalls + module stomping
└── tools/
    └── gen_shellcode.py             # generates test payloads (keystone-engine)
```

## Loader Stages

| # | Directory | Technique | Notes |
|---|-----------|-----------|-------|
| 01 | `01_create_thread` | `VirtualAlloc(RW)` → `memcpy` → `VirtualProtect(RX)` → `CreateThread` | Baseline; memory is `MEM_PRIVATE` (unbacked). |
| 02 | `02_module_stomping` | `LoadLibrary` decoy DLL → `GetProcAddress` sacrificial function → `VirtualProtect` → `memcpy` → restore → `CreateThread` | Payload executes from file-backed `MEM_IMAGE` memory (default target: `combase.dll!CStdStubBuffer_AddRef`). |
| 03 | `03_stack_spoofing` | `03` replaces `VirtualProtect` with `Patch()`: fake stack, ntdll `call r12` gadget as return address, `Fixup` restores state | Hides the loader return address from the API call stack. |
| 04 | `04_indirect_syscalls` | `03` + indirect syscalls for `NtAllocateVirtualMemory` (SSN `0x18`) and `NtProtectVirtualMemory` (SSN `0x50`) via an ntdll `syscall; ret` gadget | Removes `kernelbase.dll` from the call stack. |
| 05 | `05_combined_loader` | `04` + module stomping into an exported function of a **non-System32** DLL (`mscordacwks.dll!CLRDataCreateInstance`), loaded with `LoadLibraryEx(..., DONT_RESOLVE_DLL_REFERENCES)` | Final loader; combines all three techniques. Includes a vectored exception handler for crash diagnostics. |

Kernel structure offsets and SSNs used by the loaders target Windows 10/11 x64.

## Configuration

All loaders read a simple `key = value` config file, passed as the first
command-line argument (if omitted, `config.conf` is looked up next to the
executable and in its parent directory).

| Key | Description |
|-----|-------------|
| `type` | `local-file` or `remote-url` |
| `path` | Payload file path (relative to the config file, or absolute) or full URL |
| `dll` | Target module for module stomping (`mscordacwks.dll`, `combase.dll`, ...) |
| `function` | Exported function to overwrite (must have enough room for the payload) |

For `05_combined_loader`, `dll` + `function` select the stomping target. Using a
non-System32 DLL such as `mscordacwks.dll!CLRDataCreateInstance` avoids
System32-path image-hollowing rules and leaves ~1.1 MB of contiguous space.

## Build

Requirements: Visual Studio with the C++ x64 toolchain (`cl`, `ml64`).
Prebuilt x64 binaries are included, but each loader can be rebuilt with its
`build.bat`:

```bat
cd loaders\05_combined_loader
build.bat
```

`tools/gen_shellcode.py` requires Python 3 and `keystone-engine`
(`pip install keystone-engine`).

## Usage

Run a loader with its config file:

```powershell
cd loaders\01_create_thread
.\create_thread.exe ..\config.conf

cd ..\02_module_stomping
.\module_stomping.exe ..\config.conf

cd ..\05_combined_loader
.\combined_loader.exe ..\config-mscordacwks.conf
```

To use a customized Havoc payload, place the generated payload at
`loaders\payloads\havoc_patched.bin` and run:

```powershell
cd loaders\05_combined_loader
.\combined_loader.exe ..\config-havoc.conf
```

## Customized Havoc Payload (Optional)

The Havoc payload used with `05_combined_loader` is built from the customized
Havoc source: <https://github.com/tyeurada/myWorkshopHavoc>

Typical steps:

1. Build the payload loader stub with `TECHNIQUE=spoofing` (`payloads/Shellcode`).
2. Generate a **Windows Shellcode** payload (x64) from the Havoc client.
3. Optionally patch static signature bytes with equivalent instructions
   (e.g. replace `mov rcx, rbx` encoding `48 89 D9` with `48 8B CB`).
4. Copy the payload to `loaders\payloads\havoc_patched.bin`.

## Validation Summary

Tested in an isolated lab against **Elastic Defend 9.6.2** (Detection mode; Malware,
Malicious behavior, Memory threat and Ransomware protections enabled; no
exclusions) on Windows 10/11:

| Loader | Payload | Runtime alert |
|--------|---------|---------------|
| `01_create_thread` | `message.bin` | Memory Threat Detection Alert |
| `02_module_stomping` | `calc.bin` | None |
| `03_stack_spoofing` | `calc.bin` | Behavior + memory threat alerts |
| `04_indirect_syscalls` | `calc.bin` | Behavior + memory threat alerts |
| `05_combined_loader` | `calc.bin` | None |
| `05_combined_loader` | customized + signature-patched Havoc payload | None (C2 session established) |

Note: Elastic's Malware protection may still raise a static file-scan alert when
the unsigned lab binaries are written to disk; that is a file-write detection,
not runtime execution.

## Notes

- `01_create_thread` is intentionally a baseline and is expected to be detected
  by EDR rules that look for executable `MEM_PRIVATE` memory.
- `02`–`05` progressively remove those indicators: file-backed image memory
  (`MEM_IMAGE`), spoofed API call stacks, indirect syscalls, and non-System32
  stomping targets.
- Detection results depend on the EDR version, policy, and OS build; validate in
  your own lab.
