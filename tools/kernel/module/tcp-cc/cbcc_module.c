// SPDX-License-Identifier: GPL-2.0
/*
 * calibox congestion control as a kernel module, for arm64 kernels before 6.0
 * that cannot run BPF struct_ops. The algorithms are tools/kernel/ebpf/tcp-cc/cc.bpf.c,
 * compiled unmodified. This file supplies what BPF provided:
 *
 *   sk_storage     table keyed by socket, living from CC init to release
 *   LRU hash map   cbcc_peak, the per-path bandwidth history
 *   setsockopt     CBCC_OPT at level IPPROTO_IP through nf_sockopt. The BPF hook
 *                  takes it at IPPROTO_TCP, which a module cannot intercept
 *                  without patching kernel tables.
 *   .data map      /proc/calibox_cc, profile tunables and history
 */
#define CBCC_CC2 /* cong_control(sk, rs), as in 6.0-6.9 */
#include "cc.bpf.c"
#include "cbcc_state.h"

/* ---------------------------------------------------- socket storage ---- */

struct cbcc_entry {
	struct hlist_node node;
	const struct sock *sk;
	bool tuned;
	struct cbcc_sock sock;
	struct cbcc_tuning tuning;
	struct cbcc_ext ext;
	struct rcu_head rcu;
};

#define ENTRY_BITS 8
static struct hlist_head entries[1 << ENTRY_BITS];
static DEFINE_SPINLOCK(entries_lock);

/* Only the socket's own CC callbacks and option handler look up its entry, all
 * under the socket lock, so it cannot be freed while they use it. RCU covers
 * walking past the entries of other sockets. */
static struct cbcc_entry *entry_find(const struct sock *sk)
{
	struct cbcc_entry *e;

	rcu_read_lock();
	hlist_for_each_entry_rcu(e, &entries[hash_ptr(sk, ENTRY_BITS)], node)
		if (e->sk == sk)
			break;
	rcu_read_unlock();
	return e;
}

static void *cbcc_storage_get(const void *map, struct sock *sk, u64 flags)
{
	struct cbcc_entry *e = entry_find(sk);

	if (!e)
		return NULL;
	if (map == &cbcc_sock)
		return &e->sock;
	if (map == &cbcc_ext)
		return &e->ext;
	return e->tuned ? &e->tuning : NULL;
}

/* Options set before our CC runs on the socket. Never dereferences sk: the
 * inode number tells a reused address apart. */
struct cbcc_pending {
	const struct sock *sk;
	unsigned long ino;
	u64 used;
	struct cbcc_opt opt;
	struct cbcc_override bbr;
};

static struct cbcc_pending pending[256];
static u64 pending_clock;
static DEFINE_SPINLOCK(pending_lock);

static unsigned long sock_ino(const struct sock *sk)
{
	return sk->sk_socket ? SOCK_INODE(sk->sk_socket)->i_ino : 0;
}

static struct cbcc_pending *pending_find(const struct sock *sk)
{
	unsigned long ino = sock_ino(sk);
	int i;

	for (i = 0; ino && i < ARRAY_SIZE(pending); i++)
		if (pending[i].sk == sk && pending[i].ino == ino)
			return &pending[i];
	return NULL;
}

static void entry_apply(struct cbcc_entry *e, const struct cbcc_opt *o,
			const struct cbcc_override *bbr)
{
	e->sock.scope = o->scope;
	e->sock.generation = o->generation;
	if (o->brutal_rate)
		e->sock.brutal_rate = o->brutal_rate;
	if (o->brutal_gain)
		e->sock.brutal_gain = o->brutal_gain;
	e->sock.flags = o->flags | CBCC_F_HAS_OPT;
	e->tuning.pending = *bbr;
	if (bbr->mask)
		e->tuned = true;
}

static void entry_attach(struct sock *sk)
{
	struct cbcc_entry *e = entry_find(sk);
	struct cbcc_pending *p, copy;
	bool found = false;

	if (!e) {
		e = kzalloc(sizeof(*e), GFP_ATOMIC | __GFP_NOWARN);
		if (!e)
			return; /* the model runs without history, overrides and ECN */
		e->sk = sk;
		spin_lock_bh(&entries_lock);
		hlist_add_head_rcu(&e->node, &entries[hash_ptr(sk, ENTRY_BITS)]);
		spin_unlock_bh(&entries_lock);
	}
	spin_lock_bh(&pending_lock);
	p = pending_find(sk);
	if (p) {
		copy = *p;
		p->sk = NULL;
		found = true;
	}
	spin_unlock_bh(&pending_lock);
	if (found)
		entry_apply(e, &copy.opt, &copy.bbr);
}

static void entry_detach(struct sock *sk)
{
	struct cbcc_entry *e = entry_find(sk);

	if (!e)
		return;
	spin_lock_bh(&entries_lock);
	hlist_del_rcu(&e->node);
	spin_unlock_bh(&entries_lock);
	kfree_rcu(e, rcu);
}

/* ------------------------------------------------------ path history ---- */

static struct {
	struct cbcc_path key;
	struct cbcc_peak val;
	u64 used; /* 0 = free */
} peaks[PEAK_CAPACITY];
static u64 peak_clock;
static DEFINE_SPINLOCK(peak_lock);

static int peak_index(const struct cbcc_path *key)
{
	int i;

	for (i = 0; i < PEAK_CAPACITY; i++)
		if (peaks[i].used && !memcmp(&peaks[i].key, key, sizeof(*key)))
			return i;
	return -1;
}

/* Values are static memory, so like in a BPF LRU map a value may be recycled
 * under a reader but never freed. */
static void *cbcc_peak_lookup(const void *key)
{
	void *val = NULL;
	int i;

	spin_lock_bh(&peak_lock);
	i = peak_index(key);
	if (i >= 0) {
		peaks[i].used = ++peak_clock;
		val = &peaks[i].val;
	}
	spin_unlock_bh(&peak_lock);
	return val;
}

/* Lowest goes first: free, then paths without a scope, then calibox's. Every app
 * creates the former when one of ours is the system default, and would push out
 * the paths of long-lived calibox connections. */
static u64 peak_rank(int i)
{
	return peaks[i].used | (peaks[i].used && peaks[i].key.scope ? BIT_ULL(63) : 0);
}

static void cbcc_peak_insert(const void *key)
{
	int i, victim = 0;

	spin_lock_bh(&peak_lock);
	if (peak_index(key) < 0) {
		for (i = 1; i < PEAK_CAPACITY; i++)
			if (peak_rank(i) < peak_rank(victim))
				victim = i;
		peaks[victim].key = *(const struct cbcc_path *)key;
		memset(&peaks[victim].val, 0, sizeof(peaks[victim].val));
		peaks[victim].used = ++peak_clock;
	}
	spin_unlock_bh(&peak_lock);
}

/* ----------------------------------------------------- registration ---- */

#define BBR_WRAP(sfx) \
	static void mod_init_##sfx(struct sock *sk) \
	{ \
		entry_attach(sk); \
		cbbr_init_##sfx(sk); \
	}
BBR_WRAP(std)
BBR_WRAP(cons)
BBR_WRAP(aggr)
BBR_WRAP(insane)

static void mod_release(struct sock *sk)
{
	cbbr_release(sk);
	entry_detach(sk);
}

static void mod_brutal_init(struct sock *sk)
{
	entry_attach(sk);
	cbrutal_init(sk);
}

static void mod_brutal_release(struct sock *sk)
{
	entry_detach(sk);
}

#define BBR_KOPS(sfx, cc_name) { \
	.flags = TCP_CONG_NON_RESTRICTED, \
	.name = cc_name, \
	.owner = THIS_MODULE, \
	.init = mod_init_##sfx, \
	.release = mod_release, \
	.cong_control = cbbr_main_##sfx, \
	.set_state = cbbr_state_##sfx, \
	.cwnd_event = cbbr_event_##sfx, \
	.sndbuf_expand = cbbr_sndbuf_expand, \
	.undo_cwnd = cbbr_undo_cwnd, \
	.ssthresh = cbbr_ssthresh, \
}

/* The first CBCC_PROFILES entries are indexed by CBCC_PROFILE_*. */
static struct tcp_congestion_ops kops[] = {
	[CBCC_PROFILE_STANDARD] = BBR_KOPS(std, "cb_bbr"),
	[CBCC_PROFILE_CONSERVATIVE] = BBR_KOPS(cons, "cb_bbr_cons"),
	[CBCC_PROFILE_AGGRESSIVE] = BBR_KOPS(aggr, "cb_bbr_aggr"),
	[CBCC_PROFILE_INSANE] = BBR_KOPS(insane, "cb_bbr_insane"),
	[CBCC_PROFILES] = {
		.flags = TCP_CONG_NON_RESTRICTED,
		.name = BRUTAL_NAME,
		.owner = THIS_MODULE,
		.init = mod_brutal_init,
		.release = mod_brutal_release,
		.cong_control = cbrutal_main,
		.undo_cwnd = cbrutal_undo_cwnd,
		.ssthresh = cbrutal_ssthresh,
	},
};

/* --------------------------------------------------- socket options ---- */

static int cbcc_set(struct sock *sk, int name, sockptr_t arg, unsigned int len)
{
	struct cbcc_opt_v2 v = {};
	struct cbcc_opt *o = &v.base;
	struct cbcc_pending *p;
	struct cbcc_entry *e;
	int i, victim = 0, err = 0;

	if (sk->sk_type != SOCK_STREAM || sk->sk_protocol != IPPROTO_TCP)
		return -ENOPROTOOPT;
	if (len != sizeof(v) && len != sizeof(v.base))
		return -EINVAL;
	if (copy_from_sockptr(&v, arg, len))
		return -EFAULT;
	if (o->brutal_rate && (o->brutal_rate < BRUTAL_MIN_RATE || o->brutal_rate > BRUTAL_MAX_RATE))
		return -EINVAL;
	if (o->brutal_gain && (o->brutal_gain < BRUTAL_MIN_GAIN || o->brutal_gain > BRUTAL_MAX_GAIN))
		return -EINVAL;
	if (len == sizeof(v) && !valid_overrides(&v.bbr))
		return -EINVAL;

	lock_sock(sk);
	e = entry_find(sk);
	spin_lock_bh(&pending_lock);
	p = pending_find(sk);
	if (!memchr_inv(&v, 0, sizeof(v))) {
		/* All zero: forget everything set earlier. */
		if (p)
			p->sk = NULL;
		if (e) {
			memset(&e->sock, 0, sizeof(e->sock));
			e->tuned = false;
		}
		goto out;
	}
	/* Kept for the next init even when an entry exists: calibox switches away
	 * and back to restart the model, which drops the entry. */
	if (!sock_ino(sk)) {
		err = -EINVAL;
		goto out;
	}
	if (!p) {
		for (i = 0; i < ARRAY_SIZE(pending); i++) {
			if (!pending[i].sk) {
				victim = i;
				break;
			}
			if (pending[i].used < pending[victim].used)
				victim = i;
		}
		p = &pending[victim];
		memset(p, 0, sizeof(*p));
		p->sk = sk;
		p->ino = sock_ino(sk);
		if (e) {
			p->opt.brutal_rate = e->sock.brutal_rate;
			p->opt.brutal_gain = e->sock.brutal_gain;
		}
	}
	/* Zero keeps the current Brutal value. */
	if (!o->brutal_rate)
		o->brutal_rate = p->opt.brutal_rate;
	if (!o->brutal_gain)
		o->brutal_gain = p->opt.brutal_gain;
	p->used = ++pending_clock;
	p->opt = *o;
	p->bbr = v.bbr;
	if (e)
		entry_apply(e, o, &v.bbr);
out:
	spin_unlock_bh(&pending_lock);
	release_sock(sk);
	return err;
}

static int cbcc_get(struct sock *sk, int name, void __user *user, int *len)
{
	const struct tcp_congestion_ops *ops;
	const struct cbbr *b = ca_priv(sk);
	struct cbcc_state st = {};
	struct cbcc_entry *e;
	int err = -ENOPROTOOPT;

	if (sk->sk_type != SOCK_STREAM || sk->sk_protocol != IPPROTO_TCP)
		return err;
	if (*len != sizeof(st))
		return -EINVAL;
	lock_sock(sk);
	ops = inet_csk(sk)->icsk_ca_ops;
	if (ops >= kops && ops < kops + CBCC_PROFILES && inet_csk(sk)->icsk_ca_initialized) {
		e = entry_find(sk);
		st.mode = b->mode;
		st.flags = b->flags;
		st.min_rtt_us = b->min_rtt_us;
		st.cwnd = tcp_sk(sk)->snd_cwnd;
		st.bw = bw_bytes(sk, bbr_bw(b));
		st.pacing = sk->sk_pacing_rate;
		st.active = *active_profile(sk, ops - kops);
		if (e) {
			st.wstate = e->sock.wstate;
			st.warm_target = e->sock.warm_target;
			if (b->flags & F_ECN)
				st.delivered_ce = tcp_sk(sk)->delivered_ce - e->ext.ce_start;
		}
		err = 0;
	}
	release_sock(sk);
	if (!err && copy_to_user(user, &st, sizeof(st)))
		err = -EFAULT;
	return err;
}

static struct nf_sockopt_ops sockopts = {
	.pf = PF_INET, /* IPv6 sockets reach it too through level IPPROTO_IP */
	.set_optmin = CBCC_OPT,
	.set_optmax = CBCC_OPT + 1,
	.set = cbcc_set,
	.get_optmin = CBCC_OPT,
	.get_optmax = CBCC_OPT + 1,
	.get = cbcc_get,
	.owner = THIS_MODULE,
};

/* ---------------------------------------------------- live release ---- */

/* Hand a connection to another algorithm, as setsockopt(TCP_CONGESTION) does.
 * That function is not exported and cannot reach sockets without an owner. */
static int move_sock(struct sock *sk, const struct tcp_congestion_ops *to)
{
	struct inet_connection_sock *icsk = inet_csk(sk);
	const struct tcp_congestion_ops *from;
	int err = 0;

	/* The spinlock without ownership also excludes inet_csk_listen_stop(). */
	local_bh_disable();
	bh_lock_sock(sk);
	from = icsk->icsk_ca_ops;
	if (sock_owned_by_user(sk)) {
		err = -EAGAIN;
	} else if (entry_find(sk) && from >= kops && from < kops + ARRAY_SIZE(kops)) {
		/* No entry means the socket was destroyed or switched meanwhile. */
		if (!try_module_get(to->owner)) {
			err = -EBUSY;
			goto out;
		}
		from->release(sk);
		icsk->icsk_ca_ops = to;
		icsk->icsk_ca_setsockopt = 1;
		memset(icsk->icsk_ca_priv, 0, sizeof(icsk->icsk_ca_priv));
		if (to->flags & TCP_CONG_NEEDS_ECN)
			INET_ECN_xmit(sk);
		else
			INET_ECN_dontxmit(sk);
		if (!((1 << sk->sk_state) & (TCPF_CLOSE | TCPF_LISTEN))) {
			tcp_sk(sk)->prior_ssthresh = 0;
			if (to->init)
				to->init(sk);
			icsk->icsk_ca_initialized = 1;
		}
		module_put(THIS_MODULE);
	}
out:
	bh_unlock_sock(sk);
	local_bh_enable();
	return err;
}

/* An entry goes away before its socket is freed, so under the lock the socket
 * is still valid. */
static int entries_hold(int bucket, struct sock **sks, int max)
{
	struct cbcc_entry *e;
	int n = 0;

	spin_lock_bh(&entries_lock);
	hlist_for_each_entry(e, &entries[bucket], node) {
		struct sock *sk = (struct sock *)e->sk;

		if (n == max)
			break;
		if (refcount_inc_not_zero(&sk->sk_refcnt))
			sks[n++] = sk;
	}
	spin_unlock_bh(&entries_lock);
	return n;
}

/* Move every tracked connection to the system default, which must not be ours.
 * Listeners and sockets that never connected have no entry, see release.c. */
static int release_all(void)
{
	const struct tcp_congestion_ops *to;
	struct sock *sks[32];
	struct socket *tmp;
	int err, b, i, n, left = 0, waits = 0;

	err = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP, &tmp);
	if (err)
		return err;
	to = inet_csk(tmp->sk)->icsk_ca_ops; /* held by tmp */
	if (to >= kops && to < kops + ARRAY_SIZE(kops)) {
		sock_release(tmp);
		return -EBUSY;
	}
	do {
		if (left) {
			msleep(10);
			waits++;
		}
		left = 0;
		for (b = 0; b < ARRAY_SIZE(entries); b++) {
			n = entries_hold(b, sks, ARRAY_SIZE(sks));
			for (i = 0; i < n; i++) {
				left += !!move_sock(sks[i], to);
				sock_put(sks[i]);
			}
			left += n == ARRAY_SIZE(sks); /* maybe more in this bucket */
			cond_resched();
		}
	} while (left && waits < 200 && !fatal_signal_pending(current));
	sock_release(tmp);
	return left ? -EAGAIN : 0;
}

/* -------------------------------------------------- /proc/calibox_cc ---- */

static const char *const profile_names[CBCC_PROFILES] = {
	[CBCC_PROFILE_STANDARD] = "standard",
	[CBCC_PROFILE_CONSERVATIVE] = "conservative",
	[CBCC_PROFILE_AGGRESSIVE] = "aggressive",
	[CBCC_PROFILE_INSANE] = "insane",
};
static struct cbcc_profile default_profiles[CBCC_PROFILES];

static int proc_show(struct seq_file *m, void *v)
{
	int i;

	for (i = 0; i < CBCC_PROFILES; i++) {
#define SHOW_FIELD(field, lo, hi) \
		seq_printf(m, "%s %s %u\n", profile_names[i], #field, cbcc_profiles[i].field);
		CBCC_FIELDS(SHOW_FIELD)
#undef SHOW_FIELD
	}
	spin_lock_bh(&peak_lock);
	for (i = 0; i < PEAK_CAPACITY; i++)
		if (peaks[i].used)
			seq_printf(m, "history ipv%d tx %llu rx %llu\n",
				   peaks[i].key.family == AF_INET ? 4 : 6,
				   peaks[i].val.tx, peaks[i].val.rx);
	spin_unlock_bh(&peak_lock);
	return 0;
}

static int proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, proc_show, NULL);
}

static int proc_command(char *buf)
{
	char profile[16], field[32];
	u32 val;
	int i;

	if (!strcmp(buf, "reset")) {
		memcpy(cbcc_profiles, default_profiles, sizeof(cbcc_profiles));
		return 0;
	}
	if (!strcmp(buf, "forget")) {
		spin_lock_bh(&peak_lock);
		memset(peaks, 0, sizeof(peaks));
		spin_unlock_bh(&peak_lock);
		return 0;
	}
	if (!strcmp(buf, "release"))
		return release_all();
	if (sscanf(buf, "%15s %31s %u", profile, field, &val) != 3)
		return -EINVAL;
	for (i = 0; i < CBCC_PROFILES; i++) {
		if (strcmp(profile, profile_names[i]))
			continue;
#define SET_FIELD(name, lo, hi) \
		if (!strcmp(field, #name)) { \
			if (val < (lo) || val > (hi)) \
				return -ERANGE; \
			WRITE_ONCE(cbcc_profiles[i].name, val); \
			return 0; \
		}
		CBCC_FIELDS(SET_FIELD)
#undef SET_FIELD
	}
	return -EINVAL;
}

/* "<profile> <field> <raw value>", "reset", "forget" or "release". Gains are in 1/256. */
static ssize_t proc_write(struct file *file, const char __user *user, size_t len, loff_t *pos)
{
	char *buf;
	int err;

	if (len > 128)
		return -EINVAL;
	buf = memdup_user_nul(user, len);
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	err = proc_command(strim(buf));
	kfree(buf);
	return err ? err : len;
}

static const struct proc_ops proc_fops = {
	.proc_open = proc_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
	.proc_write = proc_write,
};

/* ------------------------------------------------------------------------ */

static int __init cbcc_load(void)
{
	int err, i;

	BUILD_BUG_ON(sizeof(struct cbbr) > ICSK_CA_PRIV_SIZE);
	BUILD_BUG_ON(sizeof(struct cbrutal) > ICSK_CA_PRIV_SIZE);
	memcpy(default_profiles, cbcc_profiles, sizeof(default_profiles));
	err = nf_register_sockopt(&sockopts);
	if (err)
		return err;
	if (!proc_create("calibox_cc", 0600, NULL, &proc_fops)) {
		err = -ENOMEM;
		goto sockopt;
	}
	for (i = 0; i < ARRAY_SIZE(kops); i++) {
		err = tcp_register_congestion_control(&kops[i]);
		if (err)
			goto ops;
	}
	return 0;
ops:
	while (i--)
		tcp_unregister_congestion_control(&kops[i]);
	remove_proc_entry("calibox_cc", NULL);
sockopt:
	nf_unregister_sockopt(&sockopts);
	return err;
}

/* Every socket using us holds a module reference, so no entry is left here. */
static void __exit cbcc_unload(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(kops); i++)
		tcp_unregister_congestion_control(&kops[i]);
	remove_proc_entry("calibox_cc", NULL);
	nf_unregister_sockopt(&sockopts);
}

module_init(cbcc_load);
module_exit(cbcc_unload);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("calibox BBRv3 and Brutal TCP congestion control");
