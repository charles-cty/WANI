/* SPDX-License-Identifier: Apache-2.0 */
/* Arguments: target PID, controller PID, and controller completion event. */
BEGIN
{
    printf("ready\n");
}

syscall::NtClose:entry
/pid == $1 && (uint32_t)arg0 == 0xffffd853/
{
    self->marker = 1;
    active = 1;
    printf("%llu begin %u\n", timestamp, tid);
}

syscall::NtClose:entry
/pid == $1 && (uint32_t)arg0 == 0xffffd852/
{
    self->marker = 1;
    active = 0;
    printf("%llu end %u\n", timestamp, tid);
}

/* NtContinue transfers control to user code without a return probe on
 * Windows. Keep tracing the subsequent calls on newly started threads. */
syscall::Nt*:entry
/pid == $1 && active && !self->marker && probefunc != "NtContinue" && probefunc != "NtContinueEx"/
{
    self->depth++;
}

syscall::Nt*:return
/pid == $1 && self->depth == 1 && !self->marker && probefunc != "NtContinue" && probefunc != "NtContinueEx"/
{
    printf("%llu return %u %s %08x\n", timestamp, tid, probefunc, (uint32_t)arg0);
}

syscall::Nt*:return
/pid == $1 && self->depth && !self->marker && probefunc != "NtContinue" && probefunc != "NtContinueEx"/
{
    self->depth--;
}

syscall::NtClose:return
/pid == $1 && self->marker/
{
    self->marker = 0;
}

syscall::NtSetEvent:entry
/pid == $2 && (uint64_t)arg0 == (uint64_t)$3/
{
    exit(0);
}
