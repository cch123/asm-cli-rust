; x64 (Windows/Linux native or --backend unicorn): Python-style strict-indented blocks
; Run: Get-Content examples\loop_and_func.asm | .\target\release\asm-cli-rust.exe

; 1. Define a persistent function in .text (indented body ending with `ret`)
add_two:
    add rax, 2
    ret

; Call `add_two` twice -> rax becomes 14 (0xe)
mov rax, 10
call add_two
call add_two

; 2. Multi-line loop block (sum 5+4+3+2+1 = 15 = 0xf)
; Dedenting back to column 0 ends the block automatically (just like Python)
mov rcx, 5
xor rax, rax
loop_start:
    add rax, rcx
    dec rcx
    jnz loop_start

; 3. Forward jump (`if/else`) using trailing `\` with indented body & nested labels -> rbx = 99 (0x63)
cmp rax, 15 \
    je is_fifteen
    mov rbx, 1
    jmp done
    is_fifteen:
        mov rbx, 99
    done:
        nop

:statics
