/* SPDX-License-Identifier: Apache-2.0 */
/* Shared x64 guest TEB view. The guest build checks each offset and size. */
WANI_TEB_FIELD(ClientId, 0x40, 16)
WANI_TEB_FIELD(ThreadLocalStoragePointer, 0x58, 8)
WANI_TEB_FIELD(Peb, 0x60, 8)
WANI_TEB_FIELD(LastErrorValue, 0x68, 4)
WANI_TEB_FIELD(CurrentLocale, 0x108, 4)
WANI_TEB_FIELD(ActivationContextStackPointer, 0x2c8, 8)
WANI_TEB_FIELD(LastStatusValue, 0x1250, 4)
WANI_TEB_FIELD(StaticUnicodeString, 0x1258, 16)
WANI_TEB_FIELD(TlsSlots, 0x1480, 512)
WANI_TEB_FIELD(TlsExpansionSlots, 0x1780, 8)
WANI_TEB_FIELD(PreferredLanguages, 0x17d0, 8)
