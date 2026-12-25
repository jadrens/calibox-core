/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Test suite for Calibox Windows WFP Fake-TCP driver (ftcp_test.exe).
 *
 * Modes:
 *   ftcp_test.exe [selftest]
 *     Runs IOCTL lifecycle/validation, IPv4 loopback (127.0.0.1), IPv6 loopback ([::1]),
 *     plain UDP fallback passthrough, and handle-close auto-cleanup tests.
 *
 *   ftcp_test.exe wire <bind_ip> <local_port> <peer_ip> <peer_port>
 *     Runs a live cross-wire Fake-TCP handshake (SYN w/ options -> SYN-ACK -> PSH|ACK ->
 *     PSH|ACK reply -> plain UDP fallback echo) + handle-close cleanup verification.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "cbftcp_ioctl.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MIMIC_TO_CONVERT 0x80u
#define TCP_F_SYN        0x02u
#define TCP_F_PSH        0x08u
#define TCP_F_ACK        0x10u

/* 12 bytes of realistic TCP SYN options: MSS=1460, SACK-Perm, WScale=7, NOPs */
static const uint8_t SAMPLE_SYN_OPTIONS[12] = {
    0x02, 0x04, 0x05, 0xb4, /* MSS = 1460 */
    0x04, 0x02,             /* SACK Permitted */
    0x03, 0x03, 0x07,       /* Window Scale = 7 */
    0x01, 0x01, 0x01        /* NOP padding to 12B (total TCP header = 32B) */
};

static int g_failures = 0;

#define CHECK(cond, fmt, ...)                                                    \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,       \
                    ##__VA_ARGS__);                                              \
            g_failures++;                                                        \
            return -1;                                                           \
        }                                                                        \
    } while (0)

static HANDLE open_drv(void)
{
    return CreateFileA(
        CBFTCP_USER_PATH_A,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
}

static BOOL drv_add_port(HANDLE h, uint16_t port, uint16_t flags)
{
    CBFTCP_PORT_REQ req = { port, flags };
    DWORD bytes = 0;
    return DeviceIoControl(h, IOCTL_CBFTCP_ADD_PORT, &req, sizeof(req), NULL, 0, &bytes, NULL);
}

static BOOL drv_remove_port(HANDLE h, uint16_t port)
{
    CBFTCP_REMOVE_REQ req = { port, 0 };
    DWORD bytes = 0;
    return DeviceIoControl(h, IOCTL_CBFTCP_REMOVE_PORT, &req, sizeof(req), NULL, 0, &bytes, NULL);
}

static BOOL drv_clear_all(HANDLE h)
{
    DWORD bytes = 0;
    return DeviceIoControl(h, IOCTL_CBFTCP_CLEAR_ALL, NULL, 0, NULL, 0, &bytes, NULL);
}

static BOOL drv_get_stats(HANDLE h, CBFTCP_STATS *st)
{
    DWORD bytes = 0;
    memset(st, 0, sizeof(*st));
    return DeviceIoControl(h, IOCTL_CBFTCP_GET_STATS, NULL, 0, st, sizeof(*st), &bytes, NULL);
}

static int stats_has_port(const CBFTCP_STATS *st, uint16_t port)
{
    for (uint32_t i = 0; i < st->active_port_count && i < CBFTCP_MAX_PORTS; i++) {
        if (st->ports[i].port == port) {
            return 1;
        }
    }
    return 0;
}

static void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static size_t build_mimic_tx(
    uint8_t       *out,
    uint8_t        flags,
    uint32_t       seq,
    uint32_t       ack,
    const uint8_t *opts,
    size_t         opts_len,
    const uint8_t *payload,
    size_t         payload_len
)
{
    out[0] = 'M';
    out[1] = 'M';
    out[2] = (uint8_t)(MIMIC_TO_CONVERT | (uint8_t)(20u + opts_len));
    out[3] = flags;
    wr_be32(out + 4, seq);
    wr_be32(out + 8, ack);
    if (opts_len > 0) {
        memcpy(out + 12, opts, opts_len);
    }
    if (payload_len > 0) {
        memcpy(out + 12 + opts_len, payload, payload_len);
    }
    return 12u + opts_len + payload_len;
}

static void set_recv_timeout(SOCKET s, DWORD ms)
{
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms));
}

static int test_ioctl_lifecycle(void)
{
    printf("=== [1/4] IOCTL Lifecycle, Validation & Auto-Cleanup ===\n");
    HANDLE h = open_drv();
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(%s) failed: err=%lu",
          CBFTCP_USER_PATH_A, (unsigned long)GetLastError());

    /* Start clean */
    CHECK(drv_clear_all(h), "IOCTL_CBFTCP_CLEAR_ALL failed");

    /* Invalid parameters must be rejected */
    CHECK(!drv_add_port(h, 0, CBFTCP_F_IPV4), "port 0 unexpectedly accepted");
    CHECK(!drv_add_port(h, 39100, 0), "flags=0 unexpectedly accepted");
    CHECK(!drv_add_port(h, 39100, 0x1000u), "invalid flag bit unexpectedly accepted");

    /* Add handle-owned port 39100 */
    CHECK(drv_add_port(h, 39100, CBFTCP_F_IPV4 | CBFTCP_F_IPV6 | CBFTCP_F_LOOPBACK),
          "add port 39100 failed: err=%lu", (unsigned long)GetLastError());

    /* Duplicate must be rejected (STATUS_ADDRESS_ALREADY_EXISTS) */
    CHECK(!drv_add_port(h, 39100, CBFTCP_F_IPV4),
          "duplicate port 39100 unexpectedly accepted");
    DWORD dup_err = GetLastError();
    printf("  duplicate port 39100 rejected as expected (Win32 err=%lu)\n", (unsigned long)dup_err);

    /* Add persistent port 39101 */
    CHECK(drv_add_port(h, 39101, CBFTCP_F_IPV4 | CBFTCP_F_PERSIST),
          "add persistent port 39101 failed: err=%lu", (unsigned long)GetLastError());

    CBFTCP_STATS st;
    CHECK(drv_get_stats(h, &st), "get_stats failed");
    CHECK(st.version == CBFTCP_ABI_VERSION, "unexpected ABI version %u", st.version);
    CHECK(stats_has_port(&st, 39100) && stats_has_port(&st, 39101),
          "expected ports 39100 and 39101 in stats");

    /* CLEAR_ALL removes persistent port 39101 while keeping handle-owned 39100 */
    CHECK(drv_clear_all(h), "clear_all failed");
    CHECK(drv_get_stats(h, &st), "get_stats after clear_all failed");
    CHECK(!stats_has_port(&st, 39101), "persistent port 39101 survived CLEAR_ALL");
    CHECK(stats_has_port(&st, 39100), "handle-owned port 39100 unexpectedly cleared");

    /* Removing non-existent port fails */
    CHECK(!drv_remove_port(h, 39101), "removing absent port unexpectedly succeeded");

    /* Close handle -> IRP_MJ_CLEANUP must auto-remove 39100 */
    CloseHandle(h);

    HANDLE h2 = open_drv();
    CHECK(h2 != INVALID_HANDLE_VALUE, "re-open driver failed");
    CHECK(drv_get_stats(h2, &st), "get_stats after close failed");
    CHECK(!stats_has_port(&st, 39100), "handle-owned port 39100 leaked after CloseHandle");
    CloseHandle(h2);

    printf("  PASS: IOCTL lifecycle & IRP_MJ_CLEANUP verified.\n");
    return 0;
}

static int test_loopback_v4(void)
{
    printf("=== [2/4] IPv4 Loopback (127.0.0.1) Mimic & Plain UDP Passthrough ===\n");
    HANDLE h = open_drv();
    CHECK(h != INVALID_HANDLE_VALUE, "open_drv failed");

    SOCKET sa = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET sb = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(sa != INVALID_SOCKET && sb != INVALID_SOCKET, "socket(AF_INET) failed");

    struct sockaddr_in aa, ab;
    memset(&aa, 0, sizeof(aa));
    memset(&ab, 0, sizeof(ab));
    aa.sin_family = AF_INET;
    aa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    aa.sin_port = htons(0);
    ab.sin_family = AF_INET;
    ab.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ab.sin_port = htons(0);

    CHECK(bind(sa, (struct sockaddr *)&aa, sizeof(aa)) == 0, "bind sa failed");
    CHECK(bind(sb, (struct sockaddr *)&ab, sizeof(ab)) == 0, "bind sb failed");

    int alen = sizeof(aa), blen = sizeof(ab);
    CHECK(getsockname(sa, (struct sockaddr *)&aa, &alen) == 0, "getsockname sa failed");
    CHECK(getsockname(sb, (struct sockaddr *)&ab, &blen) == 0, "getsockname sb failed");
    uint16_t pa = ntohs(aa.sin_port);
    uint16_t pb = ntohs(ab.sin_port);
    printf("  bound 127.0.0.1:%u <-> 127.0.0.1:%u\n", (unsigned)pa, (unsigned)pb);

    set_recv_timeout(sa, 2000);
    set_recv_timeout(sb, 2000);

    CHECK(drv_add_port(h, pa, CBFTCP_F_IPV4 | CBFTCP_F_LOOPBACK), "add port pa failed");
    CHECK(drv_add_port(h, pb, CBFTCP_F_IPV4 | CBFTCP_F_LOOPBACK), "add port pb failed");

    CBFTCP_STATS before;
    CHECK(drv_get_stats(h, &before), "get_stats(before) failed");

    /* 1) Mimic SYN with 12B TCP options (32B TCP header) */
    uint8_t tx[256], rx[256];
    size_t tx_len = build_mimic_tx(
        tx, TCP_F_SYN, 0x11223344u, 0u,
        SAMPLE_SYN_OPTIONS, sizeof(SAMPLE_SYN_OPTIONS), NULL, 0
    );
    int sent = sendto(sa, (const char *)tx, (int)tx_len, 0, (struct sockaddr *)&ab, sizeof(ab));
    CHECK(sent == (int)tx_len, "sendto(SYN v4) failed: wsa=%d", WSAGetLastError());

    struct sockaddr_in from;
    int flen = sizeof(from);
    int recvd = recvfrom(sb, (char *)rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
    CHECK(recvd == (int)tx_len, "recvfrom(SYN v4) got %d expected %zu (wsa=%d)",
          recvd, tx_len, WSAGetLastError());
    CHECK(rx[0] == 'M' && rx[1] == 'M' && rx[2] == 32u && rx[3] == TCP_F_SYN,
          "SYN v4 header mismatch: %02x %02x %02x %02x", rx[0], rx[1], rx[2], rx[3]);
    CHECK(rd_be32(rx + 4) == 0x11223344u && rd_be32(rx + 8) == 0u,
          "SYN v4 seq/ack mismatch");
    CHECK(memcmp(rx + 12, SAMPLE_SYN_OPTIONS, sizeof(SAMPLE_SYN_OPTIONS)) == 0,
          "SYN v4 TCP options corrupted");

    /* 2) Mimic PSH|ACK with odd-length payload (27 bytes -> tests odd checksum byte) */
    const char *msg_odd = "calibox-win-v4-loopback-ok!";
    size_t msg_len = strlen(msg_odd);
    tx_len = build_mimic_tx(
        tx, TCP_F_PSH | TCP_F_ACK, 0x55667788u, 0x11223345u,
        NULL, 0, (const uint8_t *)msg_odd, msg_len
    );
    sent = sendto(sb, (const char *)tx, (int)tx_len, 0, (struct sockaddr *)&aa, sizeof(aa));
    CHECK(sent == (int)tx_len, "sendto(PSH|ACK v4) failed");

    flen = sizeof(from);
    recvd = recvfrom(sa, (char *)rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
    CHECK(recvd == (int)tx_len, "recvfrom(PSH|ACK v4) got %d expected %zu", recvd, tx_len);
    CHECK(rx[0] == 'M' && rx[1] == 'M' && rx[2] == 20u && rx[3] == (TCP_F_PSH | TCP_F_ACK),
          "PSH|ACK v4 header mismatch: %02x %02x %02x %02x", rx[0], rx[1], rx[2], rx[3]);
    CHECK(rd_be32(rx + 4) == 0x55667788u && rd_be32(rx + 8) == 0x11223345u,
          "PSH|ACK v4 seq/ack mismatch");
    CHECK(memcmp(rx + 12, msg_odd, msg_len) == 0, "PSH|ACK v4 payload mismatch");

    /* 3) Plain UDP fallback passthrough */
    const char *plain = "PLAIN-UDP-V4-PASSTHROUGH";
    sent = sendto(sa, plain, (int)strlen(plain), 0, (struct sockaddr *)&ab, sizeof(ab));
    CHECK(sent == (int)strlen(plain), "sendto(plain v4) failed");
    flen = sizeof(from);
    recvd = recvfrom(sb, (char *)rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
    CHECK(recvd == (int)strlen(plain) && memcmp(rx, plain, strlen(plain)) == 0,
          "plain UDP v4 passthrough failed (recvd=%d)", recvd);

    CBFTCP_STATS after;
    CHECK(drv_get_stats(h, &after), "get_stats(after) failed");
    CHECK(after.tx_converted_v4 >= before.tx_converted_v4 + 2,
          "tx_converted_v4 did not advance (%" PRIu64 " -> %" PRIu64 ")",
          before.tx_converted_v4, after.tx_converted_v4);
    CHECK(after.loopback_converted >= before.loopback_converted + 2,
          "loopback_converted did not advance (%" PRIu64 " -> %" PRIu64 ")",
          before.loopback_converted, after.loopback_converted);
    CHECK(after.tx_udp_passthrough >= before.tx_udp_passthrough + 1,
          "tx_udp_passthrough did not advance");
    CHECK(after.inject_errors == before.inject_errors,
          "inject_errors increased (%" PRIu64 " -> %" PRIu64 ")",
          before.inject_errors, after.inject_errors);

    closesocket(sa);
    closesocket(sb);
    CloseHandle(h);
    printf("  PASS: IPv4 loopback SYN(32B)+PSH|ACK(odd)+PlainUDP verified.\n");
    return 0;
}

static int test_loopback_v6(void)
{
    printf("=== [3/4] IPv6 Loopback ([::1]) Mimic & Valid Nonzero UDP Checksum ===\n");
    HANDLE h = open_drv();
    CHECK(h != INVALID_HANDLE_VALUE, "open_drv failed");

    SOCKET sa = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET sb = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(sa != INVALID_SOCKET && sb != INVALID_SOCKET, "socket(AF_INET6) failed");

    struct sockaddr_in6 aa, ab;
    memset(&aa, 0, sizeof(aa));
    memset(&ab, 0, sizeof(ab));
    aa.sin6_family = AF_INET6;
    aa.sin6_addr = in6addr_loopback;
    aa.sin6_port = htons(0);
    ab.sin6_family = AF_INET6;
    ab.sin6_addr = in6addr_loopback;
    ab.sin6_port = htons(0);

    CHECK(bind(sa, (struct sockaddr *)&aa, sizeof(aa)) == 0, "bind sa6 failed: wsa=%d", WSAGetLastError());
    CHECK(bind(sb, (struct sockaddr *)&ab, sizeof(ab)) == 0, "bind sb6 failed: wsa=%d", WSAGetLastError());

    int alen = sizeof(aa), blen = sizeof(ab);
    CHECK(getsockname(sa, (struct sockaddr *)&aa, &alen) == 0, "getsockname sa6 failed");
    CHECK(getsockname(sb, (struct sockaddr *)&ab, &blen) == 0, "getsockname sb6 failed");
    uint16_t pa = ntohs(aa.sin6_port);
    uint16_t pb = ntohs(ab.sin6_port);
    printf("  bound [::1]:%u <-> [::1]:%u\n", (unsigned)pa, (unsigned)pb);

    set_recv_timeout(sa, 2000);
    set_recv_timeout(sb, 2000);

    CHECK(drv_add_port(h, pa, CBFTCP_F_IPV6 | CBFTCP_F_LOOPBACK), "add port pa6 failed");
    CHECK(drv_add_port(h, pb, CBFTCP_F_IPV6 | CBFTCP_F_LOOPBACK), "add port pb6 failed");

    CBFTCP_STATS before;
    CHECK(drv_get_stats(h, &before), "get_stats(before) failed");

    /* 1) Mimic SYN with options over IPv6 */
    uint8_t tx[256], rx[256];
    size_t tx_len = build_mimic_tx(
        tx, TCP_F_SYN, 0xAABBCCDDu, 0u,
        SAMPLE_SYN_OPTIONS, sizeof(SAMPLE_SYN_OPTIONS), NULL, 0
    );
    int sent = sendto(sa, (const char *)tx, (int)tx_len, 0, (struct sockaddr *)&ab, sizeof(ab));
    CHECK(sent == (int)tx_len, "sendto(SYN v6) failed: wsa=%d", WSAGetLastError());

    struct sockaddr_in6 from;
    int flen = sizeof(from);
    int recvd = recvfrom(sb, (char *)rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
    CHECK(recvd == (int)tx_len, "recvfrom(SYN v6) got %d expected %zu (wsa=%d)",
          recvd, tx_len, WSAGetLastError());
    CHECK(rx[0] == 'M' && rx[1] == 'M' && rx[2] == 32u && rx[3] == TCP_F_SYN,
          "SYN v6 header mismatch");
    CHECK(rd_be32(rx + 4) == 0xAABBCCDDu && rd_be32(rx + 8) == 0u, "SYN v6 seq/ack mismatch");
    CHECK(memcmp(rx + 12, SAMPLE_SYN_OPTIONS, sizeof(SAMPLE_SYN_OPTIONS)) == 0,
          "SYN v6 options mismatch");

    /* 2) Mimic PSH|ACK odd-length payload over IPv6 */
    const char *msg_v6 = "calibox-win-v6-odd!";
    size_t msg_len = strlen(msg_v6);
    tx_len = build_mimic_tx(
        tx, TCP_F_PSH | TCP_F_ACK, 0x01020304u, 0xAABBCCDEu,
        NULL, 0, (const uint8_t *)msg_v6, msg_len
    );
    sent = sendto(sb, (const char *)tx, (int)tx_len, 0, (struct sockaddr *)&aa, sizeof(aa));
    CHECK(sent == (int)tx_len, "sendto(PSH|ACK v6) failed");

    flen = sizeof(from);
    recvd = recvfrom(sa, (char *)rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
    CHECK(recvd == (int)tx_len, "recvfrom(PSH|ACK v6) got %d expected %zu", recvd, tx_len);
    CHECK(rx[0] == 'M' && rx[1] == 'M' && rx[2] == 20u && rx[3] == (TCP_F_PSH | TCP_F_ACK),
          "PSH|ACK v6 header mismatch");
    CHECK(rd_be32(rx + 4) == 0x01020304u && rd_be32(rx + 8) == 0xAABBCCDEu,
          "PSH|ACK v6 seq/ack mismatch");
    CHECK(memcmp(rx + 12, msg_v6, msg_len) == 0, "PSH|ACK v6 payload mismatch");

    /* 3) Plain UDP v6 passthrough */
    const char *plain6 = "PLAIN-UDP-V6-OK";
    sent = sendto(sa, plain6, (int)strlen(plain6), 0, (struct sockaddr *)&ab, sizeof(ab));
    CHECK(sent == (int)strlen(plain6), "sendto(plain v6) failed");
    flen = sizeof(from);
    recvd = recvfrom(sb, (char *)rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
    CHECK(recvd == (int)strlen(plain6) && memcmp(rx, plain6, strlen(plain6)) == 0,
          "plain UDP v6 passthrough failed");

    CBFTCP_STATS after;
    CHECK(drv_get_stats(h, &after), "get_stats(after) failed");
    CHECK(after.tx_converted_v6 >= before.tx_converted_v6 + 2,
          "tx_converted_v6 did not advance");
    CHECK(after.loopback_converted >= before.loopback_converted + 2,
          "loopback_converted did not advance");
    CHECK(after.tx_udp_passthrough >= before.tx_udp_passthrough + 1,
          "tx_udp_passthrough did not advance (v6)");
    CHECK(after.inject_errors == before.inject_errors, "inject_errors increased (v6)");

    closesocket(sa);
    closesocket(sb);
    CloseHandle(h);
    printf("  PASS: IPv6 loopback SYN(32B)+PSH|ACK(odd)+PlainUDP verified.\n");
    return 0;
}

static int test_final_cleanup_check(void)
{
    printf("=== [4/4] Final Clean State Check ===\n");
    HANDLE h = open_drv();
    CHECK(h != INVALID_HANDLE_VALUE, "open_drv failed");
    CBFTCP_STATS st;
    CHECK(drv_get_stats(h, &st), "get_stats failed");
    CloseHandle(h);

    printf("  active_ports=%" PRIu32 " tx_v4=%" PRIu64 " tx_v6=%" PRIu64
           " udp_pt=%" PRIu64 " rx_v4=%" PRIu64 " rx_v6=%" PRIu64
           " loopback=%" PRIu64 " bad_rx=%" PRIu64 " inj_err=%" PRIu64 "\n",
           st.active_port_count, st.tx_converted_v4, st.tx_converted_v6,
           st.tx_udp_passthrough, st.rx_converted_v4, st.rx_converted_v6,
           st.loopback_converted, st.rx_dropped_bad_csum_or_len, st.inject_errors);
    CHECK(st.active_port_count == 0, "expected 0 active ports after handle close, got %u",
          st.active_port_count);
    CHECK(st.inject_errors == 0, "expected 0 inject_errors, got %" PRIu64, st.inject_errors);
    printf("  PASS: All handles cleaned up with 0 active ports and 0 inject errors.\n");
    return 0;
}

static int run_wire_test(const char *bind_ip, uint16_t local_port,
                         const char *peer_ip, uint16_t peer_port)
{
    printf("=== Cross-Wire Fake-TCP Test (%s:%u <-> %s:%u) ===\n",
           bind_ip, (unsigned)local_port, peer_ip, (unsigned)peer_port);

    HANDLE h = open_drv();
    CHECK(h != INVALID_HANDLE_VALUE, "open_drv failed: err=%lu", (unsigned long)GetLastError());

    struct sockaddr_in loc, peer;
    memset(&loc, 0, sizeof(loc));
    memset(&peer, 0, sizeof(peer));
    loc.sin_family = AF_INET;
    loc.sin_port = htons(local_port);
    CHECK(inet_pton(AF_INET, bind_ip, &loc.sin_addr) == 1, "invalid bind_ip %s", bind_ip);

    peer.sin_family = AF_INET;
    peer.sin_port = htons(peer_port);
    CHECK(inet_pton(AF_INET, peer_ip, &peer.sin_addr) == 1, "invalid peer_ip %s", peer_ip);

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "socket failed");
    CHECK(bind(s, (struct sockaddr *)&loc, sizeof(loc)) == 0,
          "bind(%s:%u) failed: wsa=%d", bind_ip, (unsigned)local_port, WSAGetLastError());
    set_recv_timeout(s, 5000);

    /* Non-persistent handle-owned port registration */
    CHECK(drv_add_port(h, local_port, CBFTCP_F_IPV4),
          "drv_add_port(%u) failed: err=%lu", (unsigned)local_port, (unsigned long)GetLastError());

    CBFTCP_STATS before;
    CHECK(drv_get_stats(h, &before), "get_stats(before) failed");

    /* Step 1: Send Mimic SYN with 12B options (32B TCP header) */
    uint8_t tx[512], rx[512];
    const uint32_t cli_isn = 0x10203040u;
    size_t tx_len = build_mimic_tx(
        tx, TCP_F_SYN, cli_isn, 0u,
        SAMPLE_SYN_OPTIONS, sizeof(SAMPLE_SYN_OPTIONS), NULL, 0
    );
    int sent = sendto(s, (const char *)tx, (int)tx_len, 0, (struct sockaddr *)&peer, sizeof(peer));
    CHECK(sent == (int)tx_len, "sendto(wire SYN) failed: wsa=%d", WSAGetLastError());
    printf("  [TX] Mimic SYN sent (%zu bytes, seq=0x%08x, 12B TCP options)\n", tx_len, cli_isn);

    /* Step 2: Receive Mimic RX SYN-ACK */
    struct sockaddr_in from;
    int flen = sizeof(from);
    int recvd = recvfrom(s, (char *)rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
    CHECK(recvd >= 12, "recvfrom(wire SYN-ACK) failed: recvd=%d wsa=%d", recvd, WSAGetLastError());
    CHECK(rx[0] == 'M' && rx[1] == 'M' && (rx[2] & MIMIC_TO_CONVERT) == 0 && rx[2] >= 20u,
          "wire SYN-ACK invalid mimic header: %02x %02x %02x %02x", rx[0], rx[1], rx[2], rx[3]);
    CHECK(rx[3] == (TCP_F_SYN | TCP_F_ACK), "wire SYN-ACK expected flags 0x12 got 0x%02x", rx[3]);
    uint32_t srv_isn = rd_be32(rx + 4);
    uint32_t srv_ack = rd_be32(rx + 8);
    CHECK(srv_ack == cli_isn + 1u, "wire SYN-ACK ack mismatch: got 0x%08x expected 0x%08x",
          srv_ack, cli_isn + 1u);
    printf("  [RX] Mimic SYN-ACK received (%d bytes, doff=%u, flags=0x%02x, seq=0x%08x, ack=0x%08x)\n",
           recvd, (unsigned)rx[2], (unsigned)rx[3], srv_isn, srv_ack);

    /* Step 3: Send Mimic PSH|ACK with odd-length payload */
    const uint8_t data_payload[] = "\x00\x11" "calibox-ftcp-wire"; /* 19 bytes (odd) */
    size_t data_len = sizeof(data_payload) - 1u;
    tx_len = build_mimic_tx(
        tx, TCP_F_PSH | TCP_F_ACK, cli_isn + 1u, srv_isn + 1u,
        NULL, 0, data_payload, data_len
    );
    sent = sendto(s, (const char *)tx, (int)tx_len, 0, (struct sockaddr *)&peer, sizeof(peer));
    CHECK(sent == (int)tx_len, "sendto(wire PSH|ACK) failed");
    printf("  [TX] Mimic PSH|ACK sent (%zu bytes, payload=%zu bytes)\n", tx_len, data_len);

    /* Step 4: Receive Mimic RX PSH|ACK reply */
    flen = sizeof(from);
    recvd = recvfrom(s, (char *)rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
    CHECK(recvd >= 12, "recvfrom(wire PSH|ACK) failed: recvd=%d wsa=%d", recvd, WSAGetLastError());
    CHECK(rx[0] == 'M' && rx[1] == 'M' && rx[2] == 20u && rx[3] == (TCP_F_PSH | TCP_F_ACK),
          "wire PSH|ACK header mismatch: %02x %02x %02x %02x", rx[0], rx[1], rx[2], rx[3]);
    const char *expected_reply = "peer-ack-ok!";
    CHECK((size_t)(recvd - 12) == strlen(expected_reply) &&
          memcmp(rx + 12, expected_reply, strlen(expected_reply)) == 0,
          "wire PSH|ACK payload mismatch (len=%d)", recvd - 12);
    printf("  [RX] Mimic PSH|ACK reply verified (%d bytes: \"%.*s\")\n",
           recvd, recvd - 12, (const char *)(rx + 12));

    /* Step 5: Plain UDP fallback passthrough over wire */
    const char *plain_probe = "PLAIN-UDP-FALLBACK-PROBE";
    sent = sendto(s, plain_probe, (int)strlen(plain_probe), 0, (struct sockaddr *)&peer, sizeof(peer));
    CHECK(sent == (int)strlen(plain_probe), "sendto(plain UDP wire) failed");
    flen = sizeof(from);
    recvd = recvfrom(s, (char *)rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
    const char *plain_echo = "PLAIN-UDP-ECHO-OK";
    CHECK(recvd == (int)strlen(plain_echo) && memcmp(rx, plain_echo, strlen(plain_echo)) == 0,
          "plain UDP wire echo mismatch (recvd=%d wsa=%d)", recvd, WSAGetLastError());
    printf("  [RX] Plain UDP fallback echo verified (\"%.*s\")\n", recvd, (const char *)rx);

    /* Step 6: Check counters before close, then verify auto-cleanup on handle close */
    CBFTCP_STATS after;
    CHECK(drv_get_stats(h, &after), "get_stats(after) failed");
    printf("  [STATS] active=%u tx_v4=%" PRIu64 " rx_v4=%" PRIu64
           " udp_pt=%" PRIu64 " bad_rx=%" PRIu64 " inj_err=%" PRIu64 "\n",
           after.active_port_count, after.tx_converted_v4, after.rx_converted_v4,
           after.tx_udp_passthrough, after.rx_dropped_bad_csum_or_len, after.inject_errors);
    CHECK(after.tx_converted_v4 >= before.tx_converted_v4 + 2, "tx_converted_v4 < +2");
    CHECK(after.rx_converted_v4 >= before.rx_converted_v4 + 2, "rx_converted_v4 < +2");
    CHECK(after.tx_udp_passthrough >= before.tx_udp_passthrough + 1, "tx_udp_passthrough < +1");
    CHECK(after.inject_errors == before.inject_errors, "inject_errors increased");

    closesocket(s);
    CloseHandle(h);

    HANDLE h_chk = open_drv();
    CHECK(h_chk != INVALID_HANDLE_VALUE, "reopen driver failed");
    CBFTCP_STATS post;
    CHECK(drv_get_stats(h_chk, &post), "get_stats(post-close) failed");
    CloseHandle(h_chk);
    CHECK(post.active_port_count == 0, "handle-close auto-cleanup failed: active=%u",
          post.active_port_count);
    printf("  PASS: Cross-wire Fake-TCP + plain UDP fallback + handle-close auto-cleanup verified.\n");
    return 0;
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    int rc = 0;
    if (argc == 1 || (argc == 2 && strcmp(argv[1], "selftest") == 0)) {
        if (test_ioctl_lifecycle() != 0) rc = 1;
        if (rc == 0 && test_loopback_v4() != 0) rc = 1;
        if (rc == 0 && test_loopback_v6() != 0) rc = 1;
        if (rc == 0 && test_final_cleanup_check() != 0) rc = 1;
    } else if (argc == 6 && strcmp(argv[1], "wire") == 0) {
        uint16_t lport = (uint16_t)strtoul(argv[3], NULL, 10);
        uint16_t pport = (uint16_t)strtoul(argv[5], NULL, 10);
        rc = run_wire_test(argv[2], lport, argv[4], pport) == 0 ? 0 : 1;
    } else {
        fprintf(stderr,
            "Usage:\n"
            "  ftcp_test.exe [selftest]\n"
            "  ftcp_test.exe wire <bind_ip> <local_port> <peer_ip> <peer_port>\n"
        );
        rc = 2;
    }

    WSACleanup();
    if (rc == 0) {
        printf("ALL TESTS PASSED\n");
    } else {
        fprintf(stderr, "TESTS FAILED (failures=%d)\n", g_failures);
    }
    return rc;
}
