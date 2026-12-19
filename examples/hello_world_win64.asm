; Windows x64 (default native backend)
; Run: Get-Content examples\hello_world_win64.asm | .\target\release\asm-cli-rust.exe

section .rdata
    msg db `Hello, world!\n\0`
    msg_len equ $ - msg - 1

; Exiting `.rdata` indentation automatically returns to `.text`
:statics
sub rsp, 40
mov ecx, -11
call GetStdHandle
mov rcx, rax
lea rdx, [rel msg]
mov r8d, msg_len
; lpNumberOfBytesWritten = NULL (supported since Windows 7), lpOverlapped = NULL
xor r9d, r9d
mov qword ptr [rsp+32], NULL
call WriteFile
add rsp, 40
