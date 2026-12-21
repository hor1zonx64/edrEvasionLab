; 3.1 Stack Spoofing helper (Return Address Spoofing)
; void Patch(void* fn, int nArgs, void* gadget, ...)
;   rcx = target function
;   edx = number of target arguments (4..7)
;   r8  = ntdll `call r12` gadget
;   r9  = target arg1, stack [rsp+28h] = arg2 ... [rsp+50h] = arg7
;
; Builds a fake frame, places the ntdll gadget as the target's return
; address, jumps (not calls) into the target, and restores everything in Fixup.

OPTION CASEMAP:NONE

PUBLIC Patch

.code

Patch PROC
    sub rsp, 100h
    mov [rsp + 8], rsi
    mov [rsp + 10h], rdi
    mov [rsp + 18h], r12

    mov r10, rcx
    mov r11d, edx
    lea r12, FixupLabel

    sub rsp, 200h
    mov [rsp], r8

    mov rcx, r9
    mov rdx, [rsp + 328h]
    mov r8,  [rsp + 330h]
    mov r9,  [rsp + 338h]

    cmp r11d, 5
    jl DoCallLabel
    mov rax, [rsp + 340h]
    mov [rsp + 28h], rax
    cmp r11d, 6
    jl DoCallLabel
    mov rax, [rsp + 348h]
    mov [rsp + 30h], rax
    cmp r11d, 7
    jl DoCallLabel
    mov rax, [rsp + 350h]
    mov [rsp + 38h], rax

DoCallLabel:
    jmp r10

FixupLabel:
    mov rsi, [rsp + 208h]
    mov rdi, [rsp + 210h]
    mov r12, [rsp + 218h]
    add rsp, 300h
    ret
Patch ENDP

END
