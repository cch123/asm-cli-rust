; x86 32-bit mode (Unicorn backend)
; Run: Get-Content examples\x32_unicorn.asm | .\target\release\asm-cli-rust.exe --arch x32

section .data
    val dd 40

section .bss
    out_val resd 1

section .text
    :statics
    mov eax, 1
    add eax, 2
    push eax
    pop ebx

    ; Read from .data (40) + eax (3) -> store 43 (0x2b) into .bss
    mov ecx, dword ptr [val]
    add ecx, eax
    mov dword ptr [out_val], ecx
    mov edx, dword ptr [out_val]
