/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The first arguments are the target PID, controller PID, and event handle.
 * The remaining arguments are the syscall name,
 * selector index and value, buffer index, length index, byte offset, width,
 * and substitute value. A selector index with value 11 matches every call.
 */
BEGIN
{
    printf("result\n");
}

syscall::$4:entry
/pid == $1/
{
    self->depth++;
}

syscall::$4:entry
/pid == $1 && self->depth == 1 &&
    ($5 == 11 || (uint64_t)args[$5 == 11 ? 0 : $5] == (uint64_t)$6) &&
    (uint64_t)args[$8] >= (uint64_t)$9 + $10 && args[$7] != 0/
{
    self->buffer = (uintptr_t)args[$7];
}

syscall::$4:return
/pid == $1 && self->depth == 1 && self->buffer && (uint32_t)arg0 == 0/
{
    this->address = self->buffer + (uintptr_t)$9;
    this->data = (uint64_t*)alloca(sizeof(uint64_t));
    *this->data = (uint64_t)$11;
    this->original = copyin(this->address, $10);
    this->previous = $10 == 1 ? *(uint8_t*)this->original :
        $10 == 2 ? *(uint16_t*)this->original :
        $10 == 4 ? *(uint32_t*)this->original : *(uint64_t*)this->original;
    copyout(this->data, this->address, $10);
    printf("%s\n", this->previous == *this->data ? "unchanged" : "changed");
}

syscall::$4:return
/pid == $1 && self->depth == 1/
{
    self->buffer = 0;
}

syscall::$4:return
/pid == $1 && self->depth/
{
    self->depth--;
}

syscall::NtSetEvent:entry
/pid == $2 && (uint64_t)arg0 == (uint64_t)$3/
{
    exit(0);
}
