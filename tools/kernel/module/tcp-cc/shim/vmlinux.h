/* SPDX-License-Identifier: GPL-2.0 */
/* Lets tools/kernel/ebpf/tcp-cc/cc.bpf.c build as kernel code: real kernel headers in place
 * of the BTF dump, then drop the names cc.bpf.c defines itself. */
#ifndef CBCC_SHIM_VMLINUX_H
#define CBCC_SHIM_VMLINUX_H
#include <linux/module.h>
#include <linux/bpf.h>
#include <linux/netfilter.h>
#include <linux/proc_fs.h>
#include <linux/random.h>
#include <linux/rculist.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <net/tcp.h>

#undef AF_INET
#undef AF_INET6
#undef TCP_CONG_NON_RESTRICTED
#undef TCP_INFINITE_SSTHRESH
#undef TCP_INIT_CWND
#undef TCP_ECN_OK
#undef SOL_SOCKET
#undef SO_MAX_PACING_RATE
#undef SOL_TCP
#undef TCP_CONGESTION
#undef USEC_PER_SEC
#undef USEC_PER_MSEC
#undef NSEC_PER_USEC
#undef GSO_LEGACY_MAX_SIZE
#undef MAX_TCP_HEADER
#undef after
#define tcp_sk cbcc_tcp_sk
#define inet_csk cbcc_inet_csk
#define before cbcc_before
#define after cbcc_after
#endif
