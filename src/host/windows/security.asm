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
; Native exceptions reaching protected frames are terminal. Leaf guest-access
; helpers catch page faults before unwinding here. WASM traps use return values.
__GSHandlerCheck PROC
    mov ecx, 2
    int 29h
__GSHandlerCheck ENDP
END
