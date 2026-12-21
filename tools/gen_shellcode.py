"""Generate benign x64 test shellcode (message box and calc) for the lab.

Stand-in for the msfvenom commands used in the workshop:
  msfvenom -p windows/x64/messagebox TEXT="Workshop Test" TITLE="Success" -f raw -o message.bin
  msfvenom -p windows/x64/exec CMD=calc.exe -f raw -o calc.bin

Requires: pip install keystone-engine
"""

import os
import sys
from keystone import Ks, KS_ARCH_X86, KS_MODE_64

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "loaders", "payloads")

COMMON_PRELUDE = r"""
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 0x40

    # ---- locate kernel32.dll base via PEB ----
    mov rax, qword ptr gs:[0x60]
    mov rax, qword ptr [rax + 0x18]
    lea r12, [rax + 0x20]
    mov rdx, qword ptr [r12]
find_module:
    movzx eax, word ptr [rdx + 0x48]
    cmp eax, 24
    jne next_module
    mov rsi, qword ptr [rdx + 0x50]
    lea rdi, [rip + w_kernel32]
    mov ecx, 12
cmp_module:
    mov ax, word ptr [rsi]
    cmp ax, 0x61
    jb upper_done
    cmp ax, 0x7a
    ja upper_done
    sub ax, 0x20
upper_done:
    cmp ax, word ptr [rdi]
    jne next_module
    add rsi, 2
    add rdi, 2
    dec ecx
    jnz cmp_module
    mov rbx, qword ptr [rdx + 0x20]
    jmp got_kernel32
next_module:
    mov rdx, qword ptr [rdx]
    cmp rdx, r12
    jne find_module
    jmp shell_exit

    # ---- resolve export by name: rbx=module base, rdi=name ptr -> rax ----
resolve_api:
    mov eax, dword ptr [rbx + 0x3c]
    lea r12, [rbx + rax]
    mov eax, dword ptr [r12 + 0x88]
    test eax, eax
    jz api_not_found
    lea r12, [rbx + rax]
    mov r8d, dword ptr [r12 + 0x18]
    mov eax, dword ptr [r12 + 0x20]
    lea r14, [rbx + rax]
    mov eax, dword ptr [r12 + 0x24]
    lea r15, [rbx + rax]
    mov eax, dword ptr [r12 + 0x1c]
    lea r13, [rbx + rax]
    xor r9d, r9d
api_loop:
    cmp r9d, r8d
    jae api_not_found
    mov eax, dword ptr [r14 + r9*4]
    lea r11, [rbx + rax]
    mov r10, rdi
api_cmp:
    mov al, byte ptr [r11]
    mov dl, byte ptr [r10]
    cmp al, dl
    jne api_next
    test al, al
    jz api_found
    inc r11
    inc r10
    jmp api_cmp
api_next:
    inc r9d
    jmp api_loop
api_found:
    movzx eax, word ptr [r15 + r9*2]
    mov eax, dword ptr [r13 + rax*4]
    add rax, rbx
    ret
api_not_found:
    xor eax, eax
    ret

got_kernel32:
"""

EPILOGUE = r"""
shell_exit:
    add rsp, 0x40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
"""

DATA_KERNEL32 = r"""
w_kernel32:
    .word 0x4b, 0x45, 0x52, 0x4e, 0x45, 0x4c, 0x33, 0x32, 0x2e, 0x44, 0x4c, 0x4c
"""

MESSAGE_BODY = r"""
    lea rdi, [rip + s_LoadLibraryA]
    call resolve_api
    test rax, rax
    jz shell_exit
    mov qword ptr [rsp + 0x20], rax

    lea rdi, [rip + s_GetProcAddress]
    call resolve_api
    test rax, rax
    jz shell_exit
    mov qword ptr [rsp + 0x28], rax

    lea rcx, [rip + s_user32]
    call qword ptr [rsp + 0x20]
    test rax, rax
    jz shell_exit
    mov rbx, rax

    mov rcx, rbx
    lea rdx, [rip + s_MessageBoxA]
    call qword ptr [rsp + 0x28]
    test rax, rax
    jz shell_exit

    xor ecx, ecx
    lea rdx, [rip + s_text]
    lea r8, [rip + s_caption]
    xor r9d, r9d
    call rax
"""

MESSAGE_DATA = r"""
s_LoadLibraryA:   .asciz "LoadLibraryA"
s_GetProcAddress: .asciz "GetProcAddress"
s_user32:         .asciz "user32.dll"
s_MessageBoxA:    .asciz "MessageBoxA"
s_text:           .asciz "Workshop Test"
s_caption:        .asciz "Success"
"""

CALC_BODY = r"""
    lea rdi, [rip + s_WinExec]
    call resolve_api
    test rax, rax
    jz shell_exit

    lea rcx, [rip + s_calc]
    mov edx, 1
    call rax
"""

CALC_DATA = r"""
s_WinExec: .asciz "WinExec"
s_calc:    .asciz "calc.exe"
"""


def assemble(name, asm):
    ks = Ks(KS_ARCH_X86, KS_MODE_64)
    try:
        encoding, count = ks.asm(asm, 0)
    except Exception as exc:
        print(f"[!] Failed to assemble {name}: {exc}", file=sys.stderr)
        raise
    data = bytes(encoding)
    os.makedirs(OUT_DIR, exist_ok=True)
    out_path = os.path.join(OUT_DIR, f"{name}.bin")
    with open(out_path, "wb") as fh:
        fh.write(data)
    print(f"[+] {out_path}  ({len(data)} bytes, {count} instructions)")
    return out_path


def main():
    assemble("message", COMMON_PRELUDE + MESSAGE_BODY + EPILOGUE + DATA_KERNEL32 + MESSAGE_DATA)
    assemble("calc", COMMON_PRELUDE + CALC_BODY + EPILOGUE + DATA_KERNEL32 + CALC_DATA)


if __name__ == "__main__":
    main()
