#include <arpa/inet.h>
#include <libproc.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/socket.h>

typedef struct {
    uint8_t kind;        /* 1 = TCP, 2 = UDP */
    uint8_t is_v6;       /* 0 = IPv4 (4 bytes in *_ip), 1 = IPv6 (16 bytes in *_ip) */
    uint8_t vflags;      /* bit 0 = IPv4 capable, bit 1 = IPv6 capable */
    uint8_t tcp_listen;  /* 1 if TCP state == TSI_S_LISTEN */
    uint16_t local_port; /* host byte order */
    uint16_t remote_port;/* host byte order */
    uint8_t local_ip[16];
    uint8_t remote_ip[16];
    uint32_t uid;        /* soi_stat.vst_uid */
    uint32_t gid;        /* soi_stat.vst_gid */
} calibox_macos_sock_t;

int calibox_macos_fd_socket(int pid, int32_t fd, calibox_macos_sock_t *out) {
    struct socket_fdinfo si;
    int rc;
    const struct in_sockinfo *ini;
    uint8_t is_v6;
    uint8_t vflags = 0;

    if (out == NULL) {
        return -1;
    }

    rc = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &si, (int)sizeof(si));
    if (rc < (int)sizeof(si)) {
        return -1;
    }

    if (si.psi.soi_family != AF_INET && si.psi.soi_family != AF_INET6) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    if (si.psi.soi_kind == SOCKINFO_TCP) {
        out->kind = 1;
        out->tcp_listen = (si.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN) ? 1 : 0;
        ini = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
    } else if (si.psi.soi_kind == SOCKINFO_IN && si.psi.soi_protocol == IPPROTO_UDP) {
        out->kind = 2;
        ini = &si.psi.soi_proto.pri_in;
    } else {
        return -1;
    }

    out->local_port = ntohs((uint16_t)ini->insi_lport);
    out->remote_port = ntohs((uint16_t)ini->insi_fport);

    if ((ini->insi_vflag & INI_IPV4) != 0) {
        vflags |= 1;
    }
    if ((ini->insi_vflag & INI_IPV6) != 0) {
        vflags |= 2;
    }
    if (vflags == 0) {
        vflags = (si.psi.soi_family == AF_INET6) ? 2 : 1;
    }

    if ((ini->insi_vflag & INI_IPV6) != 0 && (ini->insi_vflag & INI_IPV4) == 0) {
        is_v6 = 1;
    } else if ((ini->insi_vflag & INI_IPV4) != 0 && (ini->insi_vflag & INI_IPV6) == 0) {
        is_v6 = 0;
    } else {
        is_v6 = (si.psi.soi_family == AF_INET6) ? 1 : 0;
    }

    out->is_v6 = is_v6;
    out->vflags = vflags;
    if (is_v6) {
        memcpy(out->local_ip, &ini->insi_laddr.ina_6, 16);
        memcpy(out->remote_ip, &ini->insi_faddr.ina_6, 16);
    } else {
        memcpy(out->local_ip, &ini->insi_laddr.ina_46.i46a_addr4, 4);
        memcpy(out->remote_ip, &ini->insi_faddr.ina_46.i46a_addr4, 4);
    }

    out->uid = (uint32_t)si.psi.soi_stat.vst_uid;
    out->gid = (uint32_t)si.psi.soi_stat.vst_gid;
    return 0;
}
