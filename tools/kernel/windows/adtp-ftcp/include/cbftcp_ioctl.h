/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Shared user/kernel IOCTL ABI for Calibox Windows WFP Fake-TCP driver (calibox_ftcp.sys).
 */

#ifndef CBFTCP_IOCTL_H
#define CBFTCP_IOCTL_H

#ifdef CBFTCP_KERNEL
#include <ntddk.h>
typedef UINT8  cbftcp_u8;
typedef UINT16 cbftcp_u16;
typedef UINT32 cbftcp_u32;
typedef UINT64 cbftcp_u64;
#else
#include <stdint.h>
#include <windows.h>
#include <winioctl.h>
typedef uint8_t  cbftcp_u8;
typedef uint16_t cbftcp_u16;
typedef uint32_t cbftcp_u32;
typedef uint64_t cbftcp_u64;
#endif

#define CBFTCP_ABI_VERSION      1u
#define CBFTCP_MAX_PORTS        64u

#define CBFTCP_DEVICE_NAME_W    L"\\Device\\CaliboxFtcp"
#define CBFTCP_SYMLINK_NAME_W   L"\\DosDevices\\CaliboxFtcp"
#define CBFTCP_USER_PATH_W      L"\\\\.\\CaliboxFtcp"
#define CBFTCP_USER_PATH_A      "\\\\.\\CaliboxFtcp"

/* Port registration flags */
#define CBFTCP_F_IPV4           0x0001u
#define CBFTCP_F_IPV6           0x0002u
#define CBFTCP_F_LOOPBACK       0x0004u
#define CBFTCP_F_PERSIST        0x0008u
#define CBFTCP_F_VALID_MASK     (CBFTCP_F_IPV4 | CBFTCP_F_IPV6 | CBFTCP_F_LOOPBACK | CBFTCP_F_PERSIST)

/* IOCTL codes (FILE_DEVICE_NETWORK, METHOD_BUFFERED) */
#define IOCTL_CBFTCP_ADD_PORT \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x801, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define IOCTL_CBFTCP_REMOVE_PORT \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x802, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define IOCTL_CBFTCP_GET_STATS \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS)

#define IOCTL_CBFTCP_CLEAR_ALL \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x804, METHOD_BUFFERED, FILE_WRITE_ACCESS)

typedef struct _CBFTCP_PORT_REQ {
    cbftcp_u16 port;   /* Host byte order, 1..=65535 */
    cbftcp_u16 flags;  /* Bitmask of CBFTCP_F_* */
} CBFTCP_PORT_REQ;

typedef struct _CBFTCP_REMOVE_REQ {
    cbftcp_u16 port;     /* Host byte order, 1..=65535 */
    cbftcp_u16 reserved; /* Must be 0 */
} CBFTCP_REMOVE_REQ;

typedef struct _CBFTCP_PORT_ENTRY {
    cbftcp_u16 port;
    cbftcp_u16 flags;
} CBFTCP_PORT_ENTRY;

typedef struct _CBFTCP_STATS {
    cbftcp_u32 version;
    cbftcp_u32 active_port_count;
    cbftcp_u64 tx_converted_v4;
    cbftcp_u64 tx_converted_v6;
    cbftcp_u64 tx_udp_passthrough;
    cbftcp_u64 rx_converted_v4;
    cbftcp_u64 rx_converted_v6;
    cbftcp_u64 rx_dropped_bad_csum_or_len;
    cbftcp_u64 inject_errors;
    cbftcp_u64 loopback_converted;
    CBFTCP_PORT_ENTRY ports[CBFTCP_MAX_PORTS];
} CBFTCP_STATS;

#endif /* CBFTCP_IOCTL_H */
