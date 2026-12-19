; Windows x64: Read input via ReadFile(STD_INPUT_HANDLE) and echo to stdout via WriteFile
; Also demonstrates auto-returning to `.text` when exiting `section .bss` indentation (no `section .text` needed)
; Run: Get-Content examples\read_input_win64.asm | .\target\release\asm-cli-rust.exe

section .bss
    buf resb 64
    nread resq 1

; Exiting `.bss` indentation automatically returns to `.text`
:stdin Halo dari stdin!

; 1. Read from STD_INPUT_HANDLE (-10) into `buf` (keep `nread` so we know how many bytes to echo)
sub rsp, 40
mov ecx, -10
call GetStdHandle
mov rcx, rax
lea rdx, [rel buf]
mov r8d, 64
lea r9, [rel nread]
mov qword ptr [rsp+32], NULL
call ReadFile

; 2. Echo the exact bytes read back to STD_OUTPUT_HANDLE (-11) with lpNumberOfBytesWritten = NULL
mov ecx, -11
call GetStdHandle
mov rcx, rax
lea rdx, [rel buf]
lea rax, [rel nread]
mov r8d, dword ptr [rax]
xor r9d, r9d
mov qword ptr [rsp+32], NULL
call WriteFile
add rsp, 40
