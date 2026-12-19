/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

/* A zero word is free. All bits set denotes the exclusive owner. */
void WINAPI RtlInitializeSRWLock(RTL_SRWLOCK* lock) { lock->Ptr = NULL; }

static BOOLEAN acquire(RTL_SRWLOCK* lock, BOOL shared, BOOL wait)
{
    for (;;) {
        void* word = __atomic_load_n(&lock->Ptr, __ATOMIC_ACQUIRE);
        uintptr_t readers = (uintptr_t)word;
        if (shared ? readers < UINTPTR_MAX - 1 : !readers) {
            void* next = (void*)(shared ? readers + 1 : UINTPTR_MAX);
            if (__atomic_compare_exchange_n(&lock->Ptr, &word, next, FALSE, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return TRUE;
        } else {
            if (!wait) return FALSE;
            if (RtlWaitOnAddress(lock, &word, sizeof(word), NULL)) __builtin_trap();
        }
    }
}

void WINAPI RtlAcquireSRWLockExclusive(RTL_SRWLOCK* lock) { acquire(lock, FALSE, TRUE); }
void WINAPI RtlAcquireSRWLockShared(RTL_SRWLOCK* lock) { acquire(lock, TRUE, TRUE); }
BOOLEAN WINAPI RtlTryAcquireSRWLockExclusive(RTL_SRWLOCK* lock) { return acquire(lock, FALSE, FALSE); }
BOOLEAN WINAPI RtlTryAcquireSRWLockShared(RTL_SRWLOCK* lock) { return acquire(lock, TRUE, FALSE); }

void WINAPI RtlReleaseSRWLockExclusive(RTL_SRWLOCK* lock)
{
    __atomic_store_n(&lock->Ptr, NULL, __ATOMIC_RELEASE);
    RtlWakeAddressAll(lock);
}

void WINAPI RtlReleaseSRWLockShared(RTL_SRWLOCK* lock)
{
    if (!__atomic_sub_fetch(&lock->Ptr, 1, __ATOMIC_RELEASE)) RtlWakeAddressAll(lock);
}

void WINAPI InitializeSRWLock(SRWLOCK* lock) { RtlInitializeSRWLock(lock); }
void WINAPI AcquireSRWLockExclusive(SRWLOCK* lock) { RtlAcquireSRWLockExclusive(lock); }
void WINAPI AcquireSRWLockShared(SRWLOCK* lock) { RtlAcquireSRWLockShared(lock); }
void WINAPI ReleaseSRWLockExclusive(SRWLOCK* lock) { RtlReleaseSRWLockExclusive(lock); }
void WINAPI ReleaseSRWLockShared(SRWLOCK* lock) { RtlReleaseSRWLockShared(lock); }
BOOLEAN WINAPI TryAcquireSRWLockExclusive(SRWLOCK* lock) { return RtlTryAcquireSRWLockExclusive(lock); }
BOOLEAN WINAPI TryAcquireSRWLockShared(SRWLOCK* lock) { return RtlTryAcquireSRWLockShared(lock); }

/* Take a sequence snapshot before dropping the caller's lock. The address
 * wait compares it again when it registers the waiter. */
void WINAPI RtlInitializeConditionVariable(RTL_CONDITION_VARIABLE* cv) { cv->Ptr = NULL; }
void WINAPI RtlWakeConditionVariable(RTL_CONDITION_VARIABLE* cv)
{
    __atomic_add_fetch(&cv->Ptr, 1, __ATOMIC_RELEASE);
    RtlWakeAddressSingle(cv);
}
void WINAPI RtlWakeAllConditionVariable(RTL_CONDITION_VARIABLE* cv)
{
    __atomic_add_fetch(&cv->Ptr, 1, __ATOMIC_RELEASE);
    RtlWakeAddressAll(cv);
}

NTSTATUS WINAPI RtlSleepConditionVariableCS(RTL_CONDITION_VARIABLE* cv, RTL_CRITICAL_SECTION* cs,
    const LARGE_INTEGER* timeout)
{
    void* epoch = __atomic_load_n(&cv->Ptr, __ATOMIC_ACQUIRE);
    RtlLeaveCriticalSection(cs);
    NTSTATUS status = RtlWaitOnAddress(cv, &epoch, sizeof(epoch), timeout);
    RtlEnterCriticalSection(cs);
    return status;
}

NTSTATUS WINAPI RtlSleepConditionVariableSRW(RTL_CONDITION_VARIABLE* cv, RTL_SRWLOCK* lock,
    const LARGE_INTEGER* timeout, ULONG flags)
{
    if (flags & ~RTL_CONDITION_VARIABLE_LOCKMODE_SHARED) return STATUS_INVALID_PARAMETER;
    void* epoch = __atomic_load_n(&cv->Ptr, __ATOMIC_ACQUIRE);
    if (flags) RtlReleaseSRWLockShared(lock);
    else RtlReleaseSRWLockExclusive(lock);
    NTSTATUS status = RtlWaitOnAddress(cv, &epoch, sizeof(epoch), timeout);
    if (flags) RtlAcquireSRWLockShared(lock);
    else RtlAcquireSRWLockExclusive(lock);
    return status;
}

void WINAPI InitializeConditionVariable(CONDITION_VARIABLE* cv) { RtlInitializeConditionVariable(cv); }
void WINAPI WakeConditionVariable(CONDITION_VARIABLE* cv) { RtlWakeConditionVariable(cv); }
void WINAPI WakeAllConditionVariable(CONDITION_VARIABLE* cv) { RtlWakeAllConditionVariable(cv); }
