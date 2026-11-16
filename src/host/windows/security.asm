; SPDX-License-Identifier: Apache-2.0
EXTERN __security_cookie:QWORD
PUBLIC __security_check_cookie
PUBLIC __GSHandlerCheck
.code
__security_check_cookie PROC
    cmp rcx, __security_cookie
    jne cookie_failure
    ret
cookie_failure:
    mov ecx, 2
    int 29h
__security_check_cookie ENDP
; Native exceptions are terminal. WASM traps use engine return values, so no
; native exception may resume or unwind a potentially corrupted frame.
__GSHandlerCheck PROC
    mov ecx, 2
    int 29h
__GSHandlerCheck ENDP
END
