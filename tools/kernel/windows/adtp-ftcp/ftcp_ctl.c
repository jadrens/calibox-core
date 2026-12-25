/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Companion CLI control tool for Calibox Windows WFP Fake-TCP driver (ftcp_ctl.exe).
 */

#include "cbftcp_ioctl.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(void)
{
    fprintf(stderr,
        "Usage:\n"
        "  ftcp_ctl add <port> [--v4] [--v6] [--loopback] [--persist | --hold]\n"
        "  ftcp_ctl remove <port>\n"
        "  ftcp_ctl stats\n"
        "  ftcp_ctl clear\n"
        "\n"
        "Notes:\n"
        "  - If neither --v4 nor --v6 is given, both IPv4 and IPv6 are enabled.\n"
        "  - By default 'add' sets --persist so the port survives after ftcp_ctl exits.\n"
        "  - Use --hold to register a non-persistent handle-owned port and wait until Enter/Ctrl-C.\n"
    );
}

static HANDLE open_driver(DWORD access)
{
    HANDLE h = CreateFileA(
        CBFTCP_USER_PATH_A,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "Failed to open %s (Win32 error %lu)\n",
                CBFTCP_USER_PATH_A, (unsigned long)GetLastError());
    }
    return h;
}

static int parse_port(const char *s, uint16_t *out)
{
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (end == s || *end != '\0' || v == 0 || v > 65535ul) {
        fprintf(stderr, "Invalid port: %s (must be 1..65535)\n", s);
        return -1;
    }
    *out = (uint16_t)v;
    return 0;
}

static void print_flags(uint16_t flags)
{
    int first = 1;
    if (flags & CBFTCP_F_IPV4) {
        printf("%sv4", first ? "" : "|");
        first = 0;
    }
    if (flags & CBFTCP_F_IPV6) {
        printf("%sv6", first ? "" : "|");
        first = 0;
    }
    if (flags & CBFTCP_F_LOOPBACK) {
        printf("%sloopback", first ? "" : "|");
        first = 0;
    }
    if (flags & CBFTCP_F_PERSIST) {
        printf("%spersist", first ? "" : "|");
        first = 0;
    }
    if (first) {
        printf("none");
    }
}

static int cmd_add(int argc, char **argv)
{
    if (argc < 3) {
        usage();
        return 2;
    }
    uint16_t port = 0;
    if (parse_port(argv[2], &port) != 0) {
        return 2;
    }

    uint16_t flags = 0;
    int hold = 0;
    int explicit_persist = 0;
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--v4") == 0) {
            flags |= CBFTCP_F_IPV4;
        } else if (strcmp(argv[i], "--v6") == 0) {
            flags |= CBFTCP_F_IPV6;
        } else if (strcmp(argv[i], "--loopback") == 0) {
            flags |= CBFTCP_F_LOOPBACK;
        } else if (strcmp(argv[i], "--persist") == 0) {
            flags |= CBFTCP_F_PERSIST;
            explicit_persist = 1;
        } else if (strcmp(argv[i], "--hold") == 0) {
            hold = 1;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    if ((flags & (CBFTCP_F_IPV4 | CBFTCP_F_IPV6)) == 0) {
        flags |= (CBFTCP_F_IPV4 | CBFTCP_F_IPV6);
    }
    if (!hold && !explicit_persist) {
        flags |= CBFTCP_F_PERSIST;
    }
    if (hold && explicit_persist) {
        fprintf(stderr, "Cannot combine --hold and --persist\n");
        return 2;
    }

    HANDLE h = open_driver(GENERIC_READ | GENERIC_WRITE);
    if (h == INVALID_HANDLE_VALUE) {
        return 1;
    }

    CBFTCP_PORT_REQ req;
    req.port = port;
    req.flags = flags;
    DWORD bytes = 0;
    if (!DeviceIoControl(h, IOCTL_CBFTCP_ADD_PORT, &req, sizeof(req), NULL, 0, &bytes, NULL)) {
        fprintf(stderr, "IOCTL_CBFTCP_ADD_PORT(%u) failed (Win32 error %lu)\n",
                (unsigned)port, (unsigned long)GetLastError());
        CloseHandle(h);
        return 1;
    }

    printf("Added port %u (", (unsigned)port);
    print_flags(flags);
    printf(")\n");

    if (hold) {
        printf("Holding handle open (press Enter or Ctrl-C to release port %u)...\n", (unsigned)port);
        fflush(stdout);
        (void)getchar();
    }

    CloseHandle(h);
    return 0;
}

static int cmd_remove(int argc, char **argv)
{
    if (argc != 3) {
        usage();
        return 2;
    }
    uint16_t port = 0;
    if (parse_port(argv[2], &port) != 0) {
        return 2;
    }

    HANDLE h = open_driver(GENERIC_READ | GENERIC_WRITE);
    if (h == INVALID_HANDLE_VALUE) {
        return 1;
    }

    CBFTCP_REMOVE_REQ req;
    req.port = port;
    req.reserved = 0;
    DWORD bytes = 0;
    if (!DeviceIoControl(h, IOCTL_CBFTCP_REMOVE_PORT, &req, sizeof(req), NULL, 0, &bytes, NULL)) {
        fprintf(stderr, "IOCTL_CBFTCP_REMOVE_PORT(%u) failed (Win32 error %lu)\n",
                (unsigned)port, (unsigned long)GetLastError());
        CloseHandle(h);
        return 1;
    }

    printf("Removed port %u\n", (unsigned)port);
    CloseHandle(h);
    return 0;
}

static int cmd_stats(void)
{
    HANDLE h = open_driver(GENERIC_READ);
    if (h == INVALID_HANDLE_VALUE) {
        return 1;
    }

    CBFTCP_STATS st;
    memset(&st, 0, sizeof(st));
    DWORD bytes = 0;
    if (!DeviceIoControl(h, IOCTL_CBFTCP_GET_STATS, NULL, 0, &st, sizeof(st), &bytes, NULL)) {
        fprintf(stderr, "IOCTL_CBFTCP_GET_STATS failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        CloseHandle(h);
        return 1;
    }
    CloseHandle(h);

    printf("CaliboxFtcp ABI version    : %" PRIu32 "\n", st.version);
    printf("Active ports               : %" PRIu32 "\n", st.active_port_count);
    for (uint32_t i = 0; i < st.active_port_count && i < CBFTCP_MAX_PORTS; i++) {
        printf("  - port %-5u (", (unsigned)st.ports[i].port);
        print_flags(st.ports[i].flags);
        printf(")\n");
    }
    printf("tx_converted_v4            : %" PRIu64 "\n", st.tx_converted_v4);
    printf("tx_converted_v6            : %" PRIu64 "\n", st.tx_converted_v6);
    printf("tx_udp_passthrough         : %" PRIu64 "\n", st.tx_udp_passthrough);
    printf("rx_converted_v4            : %" PRIu64 "\n", st.rx_converted_v4);
    printf("rx_converted_v6            : %" PRIu64 "\n", st.rx_converted_v6);
    printf("rx_dropped_bad_csum_or_len : %" PRIu64 "\n", st.rx_dropped_bad_csum_or_len);
    printf("inject_errors              : %" PRIu64 "\n", st.inject_errors);
    printf("loopback_converted         : %" PRIu64 "\n", st.loopback_converted);
    return 0;
}

static int cmd_clear(void)
{
    HANDLE h = open_driver(GENERIC_READ | GENERIC_WRITE);
    if (h == INVALID_HANDLE_VALUE) {
        return 1;
    }

    DWORD bytes = 0;
    if (!DeviceIoControl(h, IOCTL_CBFTCP_CLEAR_ALL, NULL, 0, NULL, 0, &bytes, NULL)) {
        fprintf(stderr, "IOCTL_CBFTCP_CLEAR_ALL failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        CloseHandle(h);
        return 1;
    }

    printf("Cleared all persistent ports\n");
    CloseHandle(h);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage();
        return 2;
    }

    if (strcmp(argv[1], "add") == 0) {
        return cmd_add(argc, argv);
    }
    if (strcmp(argv[1], "remove") == 0) {
        return cmd_remove(argc, argv);
    }
    if (strcmp(argv[1], "stats") == 0) {
        return cmd_stats();
    }
    if (strcmp(argv[1], "clear") == 0) {
        return cmd_clear();
    }

    usage();
    return 2;
}
