; Linux x64 (native posix_spawn + ptrace backend, direct Linux syscalls)
; Run: cat examples/hello_world_linux64.asm | ./target/release/asm-cli-rust

section .rodata
    msg db `Hello, Linux!\n\0`
    msg_len equ $ - msg - 1

section .text
    :statics
    mov rax, 1
    mov rdi, 1
    lea rsi, [rel msg]
    mov rdx, msg_len
    syscall
