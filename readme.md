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

`Up` / `Down`: command history | `Tab`: completion (registers, `xmm0..xmm15`, `mxcsr`, mnemonics, symbols, APIs, commands) | `PgUp` / `PgDn`: scroll log | `:xmm` (toggle SSE/XMM panel) | `:mem <addr|reg|sym> [n]` | `:dis [addr|reg|sym] [n]` | `:reg <name>=<val>` (supports GPR, `xmm0..xmm15`, `mxcsr`) | `:undo` | `:reset` | `:save <file>` | `:load <file>` | `:stdin <text>` | `:exports` | `:statics` | `:clear` | `Ctrl-C` / `:q`: quit

### NASM-Style Static Sections & Directives

Dedicated virtual memory sections (`.rodata`/`.rdata` read-only, `.data` read-write, `.bss` zero-initialized read-write) are mapped in the child process (and Unicorn) so NASM-style data directives work directly in the REPL:

- Sections: `section .rdata` / `section .rodata` (R-only initialized data), `section .data` (RW initialized data), `section .bss` (RW zeroed `res*` only), `section .text` (RX executable instructions, labels, and functions only; defining data/strings in `.text` or executing instructions inside `.rdata`/`.data`/`.bss` produces an error; exiting an indented data section via blank line or dedent automatically returns to `.text`)
- Child stdin (live in TUI & `:stdin` for scripts): when the child blocks in `ReadFile(GetStdHandle(-10), ...)` or Linux `read(0, ...)` inside the interactive TUI, the input bar automatically switches to `[stdin] > ` so you can type input directly and press `Enter` (while child stdout streams live and `Ctrl-C`/`Esc` interrupts blocking calls or infinite loops). For piped `.asm` scripts, `:stdin <text>` pre-queues bytes into the child's stdin pipe (supports `` :stdin `AB\n` ``, `:stdin "raw"`, or plain `:stdin Hello` with automatic `\n`).
- Data: `db`, `dw`, `dd`, `dq` (supports `"..."`, `'...'`, backtick escapes `` `Hello, world!\n\0` ``, `__utf16__(...)` / `__utf16le__` / `__utf16be__`, `__utf32__(...)`, `times N ...`; no implicit NUL terminator—use `, 0` / `, NULL` / `\0`)
- Uninitialized `.bss`: `resb`, `resw`, `resd`, `resq`
- Constants & addressing: `equ` (e.g. `msg_len equ $ - msg`, built-in `NULL = 0`), `[rel sym]` RIP-relative addressing, and `:statics` to inspect allocated addresses

Example (Windows x64):
```asm
section .rdata
    msg db `Hello, world!\n\0`
    msg_len equ $ - msg - 1
    wmsg dw __utf16__(`Hello\r\n\0`)

sub rsp, 40; mov ecx, -11; call GetStdHandle; mov rcx, rax; lea rdx, [rel msg]; mov r8d, msg_len; xor r9d, r9d; mov qword ptr [rsp+32], NULL; call WriteFile; add rsp, 40
```

### Multi-Line Labels, Loops & Functions (Python-Style Strict Indentation)

In `.text`, ending a line with `:` (a label like `loop_start:` or `add_two:`) or `\` switches the prompt from `>> ` to `... ` and auto-indents by 4 spaces in the TUI, just like Python's interactive interpreter:

- **Strict indentation**: Body lines inside a block **must** be indented deeper than the header (`Tab` / `Shift-Tab` / `Backspace` adjust 4-space indentation in TUI). Missing indentation raises `IndentationError`.
- **Ending a block**: Press `Enter` on an empty/whitespace-only line **or dedent** back to the header's column (which finishes the block and immediately processes the dedented line). `Ctrl-C` / `Esc` cancels the block.
- **Functions** (block starting with `label:` and ending with `ret`): stored permanently in `.text` without executing immediately, then callable from any later line (`call add_two`).
- **Loops & forward jumps**: assembled and executed immediately (labels are persisted in `.text`).

```asm
>> add_two:
...     add rax, 2
...     ret
...
>> mov rax, 10
>> call add_two          ; rax = 12

>> mov rcx, 5; xor rax, rax
>> loop_start:
...     add rax, rcx
...     dec rcx
...     jnz loop_start
...                      ; rax = 15, rcx = 0
```

### Native Backend Details

- **Windows x64 (`native`)**: Runs instructions in an isolated child process using a dedicated Win32 Debug API thread (`WaitForDebugEvent(INFINITE)`) + **IOCP Proactor** (`CreateIoCompletionPort` with an overlapped Named Pipe for zero-polling live child stdout/stderr, dedicated child stdin pipe for live `[stdin] > ` input, and `DebugBreakProcess` for instant `Ctrl-C` interrupts), DEP-safe W^X memory (`PAGE_READWRITE` -> `PAGE_EXECUTE_READ`), real Windows stack and TEB/PEB (`gs:`), and 47 exported Windows APIs (`VirtualAlloc`, `VirtualAlloc2`, `VirtualFree`, `MapViewOfFile3`, `UnmapViewOfFile2`, `VirtualProtect`, `VirtualQuery`, `QueryVirtualMemoryInformation`, `TerminateProcess`, `ExitProcess`, `TerminateThread`, `ExitThread`, `CreateThread`, `CreateRemoteThreadEx`, `GetCurrentProcessorNumberEx`, `QueryPerformanceCounter`, `WakeByAddressSingle`, `WakeByAddressAll`, `WaitOnAddress`, SRW lock & condition variable APIs, `ResetEvent`, `SetEvent`, `WaitForSingleObject(Ex)`, `WaitForMultipleObjects(Ex)`, `RtlRestoreContext`, `RaiseException`, `GetStdHandle`, `CloseHandle`, `ReadFile`, `WriteFile`, `Sleep`, `SleepEx`, `FlushInstructionCache`, `FlushFileBuffers`). Type `:exports` in the REPL to view all addresses and call them directly (e.g. `call GetStdHandle`, `call WriteFile`, `call VirtualAlloc`).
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
