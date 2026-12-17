# Overview

Interactive x86 (32-bit / 64-bit) assembly REPL written in Rust, powered by Keystone and Unicorn.

This project is inspired by https://github.com/poppycompass/asmshell

## Preview

![x64](images/x64.png)

## Usage

```sh
asm-cli-rust [OPTIONS]
```

Options:
- `-a, --arch <ARCH>`: Target architecture (`x64` default, or `x32`)
- `-s, --syntax <SYNTAX>`: Assembler syntax (`intel` default, `att`, `gas`, `masm`, `nasm`)
- `--initial-sp <ADDR>`: Initial stack pointer (`0x01300000` default)
- `--initial-fp <ADDR>`: Initial frame pointer (`0x10000000` default)
- `--initial-mem-begin <ADDR>`: Initial mapped memory start address (`0` default)
- `--initial-mem-size <BYTES>`: Initial mapped memory size (`0x20000000` default, 512 MiB)
- `--initial-mem-prot <PROT>`: Memory protection (`ALL` default, `READ`, `WRITE`, `EXEC`, `NONE`)

Examples:
```sh
asm-cli-rust                  # default: x64, Intel syntax
asm-cli-rust --arch x32       # 32-bit x86 mode
asm-cli-rust --syntax att     # AT&T syntax
```

`Up` / `Down`: command history

## Build from source

### Prerequisites
- Rust toolchain (edition 2024)
- C/C++ compiler toolchain (MSVC on Windows, GCC/Clang on Linux/macOS)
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

### Linux / macOS

```sh
cargo build --release
```

## Go version

https://github.com/cch123/asm-cli
