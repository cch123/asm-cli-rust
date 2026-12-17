# Overview

Interactive x86 (32-bit / 64-bit) assembly REPL written in Rust, powered by Keystone, native child-process execution (Windows & Linux x64), and Unicorn.

This project is inspired by https://github.com/poppycompass/asmshell

## Preview

![x64](images/x64.png)

## Usage

```sh
asm-cli-rust [OPTIONS]
```

Options:
- `-a, --arch <ARCH>`: Target architecture (`x64` default, or `x32`)
- `-b, --backend <BACKEND>`: Execution backend on Windows/Linux x64 (`native` default for `x64`, `unicorn` default for `x32`)
- `-s, --syntax <SYNTAX>`: Assembler syntax (`intel` default, `att`, `gas`, `masm`, `nasm`)
- `--no-tui`: Disable the interactive TUI and use plain line-by-line stdout output
- `--initial-sp <ADDR>`: Initial stack pointer for Unicorn backend (`0x01300000` default)
- `--initial-fp <ADDR>`: Initial frame pointer for Unicorn backend (`0x10000000` default)
- `--initial-mem-begin <ADDR>`: Initial mapped memory start address for Unicorn backend (`0` default)
- `--initial-mem-size <BYTES>`: Initial mapped memory size for Unicorn backend (`0x20000000` default, 512 MiB)
- `--initial-mem-prot <PROT>`: Memory protection for Unicorn backend (`ALL` default, `READ`, `WRITE`, `EXEC`, `NONE`)

Examples:
```sh
asm-cli-rust                    # default: x64, native child-process backend, Intel syntax
asm-cli-rust --backend unicorn  # x64 with Unicorn emulator
asm-cli-rust --arch x32         # 32-bit x86 mode (Unicorn)
asm-cli-rust --syntax att       # AT&T syntax
```

`Up` / `Down`: command history | `PgUp` / `PgDn`: scroll log | `:exports`: list Win32 exports | `:clear`: clear log | `Ctrl-C` / `:q`: quit

### Native Backend Details

- **Windows x64 (`native`)**: Runs instructions in an isolated child process using the Win32 Debug API with DEP-safe W^X memory (`PAGE_READWRITE` -> `PAGE_EXECUTE_READ`), real Windows stack and TEB/PEB (`gs:`), captured child stdout/stderr in the TUI log panel, and 47 exported Windows APIs (`VirtualAlloc`, `VirtualAlloc2`, `VirtualFree`, `MapViewOfFile3`, `UnmapViewOfFile2`, `VirtualProtect`, `VirtualQuery`, `QueryVirtualMemoryInformation`, `TerminateProcess`, `ExitProcess`, `TerminateThread`, `ExitThread`, `CreateThread`, `CreateRemoteThreadEx`, `GetCurrentProcessorNumberEx`, `QueryPerformanceCounter`, `WakeByAddressSingle`, `WakeByAddressAll`, `WaitOnAddress`, SRW lock & condition variable APIs, `ResetEvent`, `SetEvent`, `WaitForSingleObject(Ex)`, `WaitForMultipleObjects(Ex)`, `RtlRestoreContext`, `RaiseException`, `GetStdHandle`, `CloseHandle`, `ReadFile`, `WriteFile`, `Sleep`, `SleepEx`, `FlushInstructionCache`, `FlushFileBuffers`). Type `:exports` in the REPL to view all addresses and call them directly (e.g. `call GetStdHandle`, `call WriteFile`, `call VirtualAlloc`).
- **Linux x64 (`native`)**: Spawns a child stub via `posix_spawn` + `ptrace` with a strictly `PROT_READ | PROT_EXEC` code page (DEP/W^X safe) and direct native `syscall` support (no function exports).

## Build from source

### Prerequisites
- Rust toolchain (edition 2024)
- C/C++ compiler toolchain (MSVC on Windows, GCC/Clang on Linux)
- CMake & Ninja
- LLVM / Clang (`libclang`, required by `bindgen` for `unicorn-engine-sys`)
- Python 3

### Windows (MSVC)

1. Install **Visual Studio** (Desktop development with C++), **CMake**, **Ninja**, **LLVM**, and **Python 3**.
2. Enable **Windows Developer Mode** (*Settings → System → For developers → Developer Mode: On*) so CMake can create symbolic links during the Unicorn static archive step without elevation.
3. From a **Developer Command Prompt / Developer PowerShell for VS**, build:
   ```powershell
   $env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"
   $env:CMAKE_GENERATOR = "Ninja"
   cargo build --release
   ```
   The compiled binary will be at `target\release\asm-cli-rust.exe`.

### Linux

```sh
cargo build --release
```

## Go version

https://github.com/cch123/asm-cli
