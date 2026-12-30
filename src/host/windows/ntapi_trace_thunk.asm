; SPDX-License-Identifier: Apache-2.0
; Non-invasive x64 trampoline dispatcher for WANI run-pe NTAPI tracing (Option 4A).
;
; Per-API stub contract (32 bytes, PAGE_EXECUTE_READ):
;   mov r10d, (arity << 16) | api_id
;   mov r11, target_function_address
;   mov rax, OFFSET wani_ntapi_trace_thunk
;   jmp rax
;
; Stack alignment on entry: rsp % 16 == 8 (direct jmp from caller's call).
; After 4 pushes (32 bytes) + sub rsp, 1A8h (424 bytes): rsp % 16 == 0.
;
; Frame layout [rsp + 000h .. 1A7h]:
;   000h .. 01Fh (32B)  : outgoing shadow space
;   020h .. 07Fh (96B)  : outgoing stack args 4..15
;   080h .. 0FFh (128B) : saved_args[0..15]
;   100h .. 19Fh (160B) : TraceFrame scratch
;   1A0h .. 1A7h (8B)   : saved return value (rax)
;
; Caller's original stack args start at rsp + 1A8h + 20h + 28h = rsp + 1F0h.

EXTERN wani_ntapi_trace_enter:PROC
EXTERN wani_ntapi_trace_leave:PROC
PUBLIC wani_ntapi_trace_thunk

.code

wani_ntapi_trace_thunk PROC FRAME
    push rbp
    .pushreg rbp
    push rbx
    .pushreg rbx
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    sub rsp, 1A8h
    .allocstack 1A8h
    .endprolog

    ; Unpack api_id (ebx), arity (r12d), target address (r13).
    mov ebx, r10d
    and ebx, 0FFFFh
    mov r12d, r10d
    shr r12d, 16
    mov r13, r11

    ; Save register arguments 0..3.
    mov [rsp + 80h], rcx
    mov [rsp + 88h], rdx
    mov [rsp + 90h], r8
    mov [rsp + 98h], r9

    ; Zero saved_args[4..15] and outgoing stack slots [020h..07Fh].
    xor eax, eax
    mov r10d, 12
    lea r11, [rsp + 0A0h]
    lea rbp, [rsp + 20h]
zero_loop:
    mov [r11], rax
    mov [rbp], rax
    add r11, 8
    add rbp, 8
    dec r10d
    jnz zero_loop

    ; Copy only actual caller stack arguments (max(0, arity - 4)), clamped to 12.
    cmp r12d, 4
    jbe skip_stack_copy
    mov r10d, r12d
    sub r10d, 4
    cmp r10d, 12
    jbe copy_count_ok
    mov r10d, 12
copy_count_ok:
    xor eax, eax
copy_loop:
    mov r11, [rsp + 1F0h + rax*8]
    mov [rsp + 0A0h + rax*8], r11
    mov [rsp + 20h + rax*8], r11
    inc rax
    cmp eax, r10d
    jb copy_loop
skip_stack_copy:

    ; wani_ntapi_trace_enter(uint32_t api_id, const uint64_t* args, void* frame)
    mov ecx, ebx
    lea rdx, [rsp + 80h]
    lea r8, [rsp + 100h]
    call wani_ntapi_trace_enter

    ; Restore register arguments and invoke the real ntdll.dll Nt* implementation.
    mov rcx, [rsp + 80h]
    mov rdx, [rsp + 88h]
    mov r8, [rsp + 90h]
    mov r9, [rsp + 98h]
    call r13

    ; Preserve return value across trace_leave.
    mov [rsp + 1A0h], rax

    ; wani_ntapi_trace_leave(uint32_t api_id, const uint64_t* args, uint64_t ret, void* frame)
    mov ecx, ebx
    lea rdx, [rsp + 80h]
    mov r8, rax
    lea r9, [rsp + 100h]
    call wani_ntapi_trace_leave

    mov rax, [rsp + 1A0h]
    add rsp, 1A8h
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
wani_ntapi_trace_thunk ENDP

END
