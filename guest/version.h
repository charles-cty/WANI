/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_GUEST_VERSION_H
#define WANI_GUEST_VERSION_H

/* Version data describes the Windows NT contract implemented by the guest SDK. */
enum {
    wani_guest_major_version = 10,
    wani_guest_minor_version = 0,
    wani_guest_build_number = 26100,
    wani_guest_version = wani_guest_major_version | (wani_guest_minor_version << 8) |
        (wani_guest_build_number << 16)
};

#endif
