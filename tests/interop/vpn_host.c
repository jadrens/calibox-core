// Link with libcalibox.so. Run in a temporary writable directory on Linux or Android.
#include "calibox.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static atomic_int tcp, udp, packages, released, deny;
static int tun[2], stop_pipe[2];
static const char *config = "vpn-test.yaml";

static int protect(void *ctx, int fd) {
    int type;
    socklen_t size = sizeof(type);
    assert(ctx == tun && getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) == 0);
    struct sockaddr_in peer;
    size = sizeof(peer);
    assert(getpeername(fd, (void *)&peer, &size) < 0 && errno == ENOTCONN);
    if (type == SOCK_STREAM) tcp++;
    else udp++;
    return !deny;
}

static int owner(void *ctx, int proto, const char *src, const char *dst) {
    assert(ctx == tun && (proto == 6 || proto == 17));
    assert(strncmp(dst, "127.0.0.1:", 10) == 0);
    if (proto == 17) assert(strcmp(src, "172.19.0.1:32000") == 0);
    return 12345;
}

static size_t package(void *ctx, uint32_t uid, uint8_t *out, size_t capacity) {
    const char name[] = "org.example.vpn";
    assert(ctx == tun && uid == 12345 && capacity >= sizeof(name));
    packages++;
    memcpy(out, name, sizeof(name) - 1);
    return sizeof(name) - 1;
}

static void release(void *ctx) {
    assert(ctx == tun);
    released++;
}

static CaliboxHostV1 host = {tun, protect, owner, package, release};

static void *run(void *unused) {
    (void)unused;
    int status = calibox_run_v1(config, tun[0], stop_pipe[0], &host);
    if (status) fprintf(stderr, "host returned %d\n", status);
    assert(status == 0);
    return NULL;
}

static int local(int type, struct sockaddr_in *addr) {
    int fd = socket(AF_INET, type, 0);
    *addr = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(fd, (void *)addr, sizeof(*addr)) == 0);
    socklen_t size = sizeof(*addr);
    assert(getsockname(fd, (void *)addr, &size) == 0);
    return fd;
}

static void put16(uint8_t *buf, unsigned value) {
    buf[0] = value >> 8;
    buf[1] = value;
}

static void send_udp(int port, const void *data, size_t n) {
    uint8_t ip[1500] = {0x45,0,0,0,0,0,0,0,64,17,0,0,172,19,0,1,127,0,0,1};
    assert(n <= sizeof(ip) - 28);
    put16(ip + 2, 28 + n);
    unsigned sum = 0;
    for (int i = 0; i < 20; i += 2) sum += ip[i] * 256 + ip[i + 1];
    while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
    put16(ip + 10, ~sum);
    put16(ip + 20, 32000);
    put16(ip + 22, port);
    put16(ip + 24, 8 + n);
    memcpy(ip + 28, data, n);
    assert(write(tun[1], ip, n + 28) == (ssize_t)n + 28);
}

static void check_udp(void) {
    uint8_t packet[1500];
    struct sockaddr_in echo, peer;
    int fd = local(SOCK_DGRAM, &echo);
    send_udp(ntohs(echo.sin_port), "ping", 4);
    socklen_t size = sizeof(peer);
    assert(recvfrom(fd, packet, sizeof(packet), 0, (void *)&peer, &size) == 4);
    assert(memcmp(packet, "ping", 4) == 0);
    for (int n = 0; n < 3; n++) {
        assert(sendto(fd, "pong", 4, 0, (void *)&peer, size) == 4);
        assert(read(tun[1], packet, sizeof(packet)) == 32);
        assert(memcmp(packet + 28, "pong", 4) == 0);
    }
    struct sockaddr_in second, third, mapped;
    int other = local(SOCK_DGRAM, &second);
    int unsolicited = local(SOCK_DGRAM, &third);
    send_udp(ntohs(second.sin_port), "next", 4);
    size = sizeof(mapped);
    assert(recvfrom(other, packet, sizeof(packet), 0, (void *)&mapped, &size) == 4);
    assert(memcmp(packet, "next", 4) == 0);
    assert(mapped.sin_port == peer.sin_port && mapped.sin_addr.s_addr == peer.sin_addr.s_addr);
    assert(sendto(unsolicited, "peer", 4, 0, (void *)&mapped, size) == 4);
    assert(read(tun[1], packet, sizeof(packet)) == 32);
    assert(memcmp(packet + 28, "peer", 4) == 0);
    assert(memcmp(packet + 20, &third.sin_port, 2) == 0);
    assert(packet[22] * 256 + packet[23] == 32000);
    close(unsolicited);
    close(other);
    close(fd);
    const uint8_t dns[] = {1,2,1,0,0,1,0,0,0,0,0,0,3,'v','p','n',7,'i','n','v','a','l','i','d',0,0,1,0,1};
    send_udp(53, dns, sizeof(dns));
    assert(read(tun[1], packet, sizeof(packet)) > 28 + (ssize_t)sizeof(dns));
    assert(packet[28] == 1 && packet[29] == 2 && packet[35] == 1);
    assert(udp == 1);
}

static void check_tcp(struct sockaddr_in proxy) {
    struct sockaddr_in echo;
    int listener = local(SOCK_STREAM, &echo);
    assert(listen(listener, 2) == 0);
    for (int attempt = 0; attempt < 2; attempt++) {
        deny = attempt;
        int fd;
        for (;;) {
            fd = socket(AF_INET, SOCK_STREAM, 0);
            if (connect(fd, (void *)&proxy, sizeof(proxy)) == 0) break;
            assert(errno == ECONNREFUSED);
            close(fd);
            usleep(10000);
        }
        uint8_t req[] = {5,1,0,5,1,0,1,127,0,0,1,0,0};
        memcpy(req + 11, &echo.sin_port, 2);
        assert(write(fd, req, sizeof(req)) == sizeof(req));
        uint8_t reply[12];
        assert(recv(fd, reply, sizeof(reply), MSG_WAITALL) == sizeof(reply));
        assert(reply[0] == 5 && reply[1] == 0 && reply[2] == 5);
        if (deny) assert(reply[3] != 0);
        else {
            assert(reply[3] == 0);
            int peer = accept(listener, NULL, NULL);
            assert(write(fd, "x", 1) == 1 && read(peer, reply, 1) == 1 && *reply == 'x');
            assert(write(peer, "y", 1) == 1 && read(fd, reply, 1) == 1 && *reply == 'y');
            close(peer);
        }
        close(fd);
    }
    deny = 0;
    close(listener);
    assert(tcp == 2);
}

int main(void) {
    alarm(15);
    struct sockaddr_in proxy, dns;
    int reserved = local(SOCK_STREAM, &proxy);
    int dns_fd = local(SOCK_DGRAM, &dns);
    FILE *out = fopen(config, "wx");
    assert(out);
    fprintf(out, "inbounds:\n  - {name: vpn, type: socks5, listen: '127.0.0.1:%d'}\n"
            "proxy:\n  tun: {inbound: vpn, stack: smoltcp, mtu: 1420, enable-endpoint-independent-nat: true}\n"
            "dns: {enable: true, mode: fake-ip, enable-dns-hijack: true, listen: '127.0.0.1:%d'}\n"
            "route:\n  - 'AND,((UID,12345),(PROCESS-NAME,org.example.vpn)),DIRECT'\n  - MATCH,REJECT\n",
            ntohs(proxy.sin_port), ntohs(dns.sin_port));
    fclose(out);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, tun) == 0 && pipe(stop_pipe) == 0);
    assert(fcntl(tun[0], F_SETFL, O_NONBLOCK) == 0);
    assert(calibox_run_v1(config, -1, stop_pipe[0], &host) == -1 && released == 1);
    assert(calibox_run_v1(config, tun[0], stop_pipe[0], NULL) == -1);
    close(reserved);
    close(dns_fd);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, run, NULL) == 0);
    check_tcp(proxy);
    assert(calibox_run_v1(config, tun[0], stop_pipe[0], &host) == -2 && released == 2);
    check_udp();
    assert(packages == 4 && write(stop_pipe[1], "s", 1) == 1);
    assert(pthread_join(thread, NULL) == 0 && released == 3);
    for (int i = 0; i < 2; i++) {
        assert(close(tun[i]) == 0 && close(stop_pipe[i]) == 0);
    }
    assert(unlink(config) == 0);
    puts("PASS: UID/package, TCP protect/deny, raw UDP x3, shared port and third peer, DNS, shutdown, release, FD ownership");
}
