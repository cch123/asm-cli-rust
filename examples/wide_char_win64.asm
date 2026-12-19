; Windows x64: UTF-16 wide char (.rdata), VirtualAlloc/VirtualFree, and QueryPerformanceCounter
; Run: Get-Content examples\wide_char_win64.asm | .\target\release\asm-cli-rust.exe

section .rdata
    wmsg dw __utf16__(`Hello UTF-16!\r\n\0`)
    wmsg_bytes equ $ - wmsg

section .bss
    qpc_val resq 1

section .text
    :statics

    ; 1. Allocate 4 KiB RW memory via VirtualAlloc
    sub rsp, 40
    xor rcx, rcx
    mov rdx, 4096
    mov r8d, 0x3000
    mov r9d, 4
    call VirtualAlloc
    add rsp, 40

    ; Save allocated address in rbx and write 0x1337 into it
    mov rbx, rax
    mov qword ptr [rbx], 0x1337
    mov r12, qword ptr [rbx]

    ; 2. Free the allocated memory via VirtualFree
    sub rsp, 40
    mov rcx, rbx
    xor rdx, rdx
    mov r8d, 0x8000
    call VirtualFree
    add rsp, 40

    ; 3. Query high-resolution performance counter into .bss
    sub rsp, 40
    lea rcx, [rel qpc_val]
    call QueryPerformanceCounter
    lea rax, [rel qpc_val]
    mov r13, qword ptr [rax]
    add rsp, 40
