// SPDX-License-Identifier: GPL-2.0-or-later
// Records on every inet socket which process opened it, and finds the record for a connection.
//
// The record is socket storage, so it goes away with the socket. `find` is not attached: calibox runs it
// with BPF_PROG_TEST_RUN, and the kernel's own socket lookup picks the socket.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define IPPROTO_TCP 6
#define ETH_HLEN 14

// Only the fields used here. CO-RE finds their offsets in the running kernel.
#define KERNEL __attribute__((preserve_access_index))
typedef struct {
	__u32 val;
} KERNEL kuid_t;
typedef struct {
	__u32 val;
} KERNEL kgid_t;
struct cred {
	kgid_t egid;
} KERNEL;
struct task_struct {
	int exit_state;
	int tgid;
	__u64 start_boottime;
	struct task_struct *group_leader;
	const struct cred *cred;
	__u64 self_exec_id;
} KERNEL;
struct sock_common {
	unsigned char skc_reuse : 4;
	unsigned char skc_reuseport : 1;
} KERNEL;
struct sock {
	struct sock_common __sk_common;
	kuid_t sk_uid;
} KERNEL;

struct record {
	__u64 sock;
	// The main thread. Only read after `start` was compared.
	__u64 task;
	__u64 start;
	__u64 exec;
	__u32 pid;
	__u32 gid;
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct record);
} owners SEC(".maps");

static __always_inline void fill(struct record *r)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	const struct cred *cred;

	task = BPF_CORE_READ(task, group_leader);
	cred = BPF_CORE_READ(task, cred);
	r->task = (__u64)task;
	r->start = BPF_CORE_READ(task, start_boottime);
	r->exec = BPF_CORE_READ(task, self_exec_id);
	r->pid = bpf_get_current_pid_tgid() >> 32;
	r->gid = BPF_CORE_READ(cred, egid.val);
}

SEC("cgroup/sock_create")
int owner_create(struct bpf_sock *ctx)
{
	struct record *r;

	if (ctx->type != 1 && ctx->type != 2) // SOCK_STREAM, SOCK_DGRAM
		return 1;
	r = bpf_sk_storage_get(&owners, ctx, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (r) {
		// Turns the pointer into a number, which `find` can pass to bpf_probe_read_kernel.
		r->sock = (__u64)ctx;
		fill(r);
	}
	return 1;
}

// Sockets from before the start and those of the kernel have no record, and do not get one here.
static __always_inline int connected(struct bpf_sock_addr *ctx)
{
	struct record *r = ctx->sk ? bpf_sk_storage_get(&owners, ctx->sk, 0, 0) : NULL;

	if (r)
		fill(r);
	return 1;
}

SEC("cgroup/connect4")
int owner_connect4(struct bpf_sock_addr *ctx)
{
	return connected(ctx);
}

SEC("cgroup/connect6")
int owner_connect6(struct bpf_sock_addr *ctx)
{
	return connected(ctx);
}

// Runs for every datagram of an unconnected socket, so it only writes when another process sends.
static __always_inline int sent(struct bpf_sock_addr *ctx)
{
	struct record *r = ctx->sk ? bpf_sk_storage_get(&owners, ctx->sk, 0, 0) : NULL;

	if (r && r->pid != bpf_get_current_pid_tgid() >> 32)
		fill(r);
	return 1;
}

SEC("cgroup/sendmsg4")
int owner_sendmsg4(struct bpf_sock_addr *ctx)
{
	return sent(ctx);
}

SEC("cgroup/sendmsg6")
int owner_sendmsg6(struct bpf_sock_addr *ctx)
{
	return sent(ctx);
}

// Follows the Ethernet header of the test packet. Addresses and ports are in network order.
struct query {
	__be32 local[4];
	__be32 remote[4];
	__be16 local_port;
	__be16 remote_port;
	__u8 protocol;
	__u8 ipv6;
	__u8 pad[2];
};

enum {
	FOUND = 1,
	// The socket is bound to no address, so another host could use the same port.
	WILDCARD = 2,
	// The process still runs, and runs the same program.
	SAME = 4,
	EXITED = 8,
};

struct answer {
	__u64 start;
	__u64 exec;
	__u32 pid;
	__u32 uid;
	__u32 gid;
	__u32 mark;
	__u32 flags;
	__u32 pad;
};

static __always_inline __u32 state(const struct record *r)
{
	struct task_struct *task = (void *)r->task;

	// A process that is gone can have left its memory to another one.
	if (BPF_CORE_READ(task, tgid) != r->pid || BPF_CORE_READ(task, start_boottime) != r->start ||
	    BPF_CORE_READ(task, exit_state))
		return EXITED;
	return BPF_CORE_READ(task, self_exec_id) == r->exec ? SAME : 0;
}

static __always_inline void describe(struct bpf_sock *sk, const struct query *q, struct answer *a)
{
	struct record *r;
	struct sock *kernel;

	// Listeners and connections that are not set up yet.
	if (q->protocol == IPPROTO_TCP && sk->state == BPF_TCP_LISTEN)
		return;
	r = bpf_sk_storage_get(&owners, sk, 0, 0);
	if (!r)
		return;
	kernel = (void *)r->sock;
	// Others can be bound to the same port, and the kernel only returns one of them.
	if (q->protocol != IPPROTO_TCP &&
	    (BPF_CORE_READ_BITFIELD_PROBED(kernel, __sk_common.skc_reuse) ||
	     BPF_CORE_READ_BITFIELD_PROBED(kernel, __sk_common.skc_reuseport)))
		return;
	a->flags = FOUND | state(r);
	if (q->ipv6 ? !(sk->src_ip6[0] | sk->src_ip6[1] | sk->src_ip6[2] | sk->src_ip6[3]) : !sk->src_ip4)
		a->flags |= WILDCARD;
	a->start = r->start;
	a->exec = r->exec;
	a->pid = r->pid;
	a->gid = r->gid;
	a->mark = sk->mark;
	a->uid = BPF_CORE_READ(kernel, sk_uid.val);
}

SEC("classifier")
int owner_find(struct __sk_buff *skb)
{
	struct query q;
	struct answer a = {};
	struct bpf_sock_tuple t = {};
	struct bpf_sock *sk;
	__u32 size;

	if (bpf_skb_load_bytes(skb, ETH_HLEN, &q, sizeof(q)))
		return 0;
	// The lookup is for a packet that arrives, so the source is the remote side.
	if (q.ipv6) {
		__builtin_memcpy(t.ipv6.saddr, q.remote, 16);
		__builtin_memcpy(t.ipv6.daddr, q.local, 16);
		t.ipv6.sport = q.remote_port;
		t.ipv6.dport = q.local_port;
		size = sizeof(t.ipv6);
	} else {
		t.ipv4.saddr = q.remote[0];
		t.ipv4.daddr = q.local[0];
		t.ipv4.sport = q.remote_port;
		t.ipv4.dport = q.local_port;
		size = sizeof(t.ipv4);
	}
	sk = q.protocol == IPPROTO_TCP ? bpf_sk_lookup_tcp(skb, &t, size, BPF_F_CURRENT_NETNS, 0)
				       : bpf_sk_lookup_udp(skb, &t, size, BPF_F_CURRENT_NETNS, 0);
	if (sk) {
		describe(sk, &q, &a);
		bpf_sk_release(sk);
	}
	bpf_skb_store_bytes(skb, ETH_HLEN, &a, sizeof(a), 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
