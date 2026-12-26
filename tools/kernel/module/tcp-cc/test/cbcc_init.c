// SPDX-License-Identifier: GPL-2.0
/* PID 1 of the tcp_cbcc.ko QEMU tests. argv[1]: functional | network | paths | release | stress */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <linux/types.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "cbcc.h"
#include "cbcc_state.h"

static int failed;
static const char *const names[] = { "cb_bbr", "cb_bbr_cons", "cb_bbr_aggr", "cb_bbr_insane", "cb_brutal" };

static void check(int ok, const char *what)
{
	int e = errno;

	printf("%s %s", ok ? "ok   " : "FAIL ", what);
	printf(ok ? "\n" : " (errno %d)\n", e);
	failed += !ok;
}

static double now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static int put(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC), n;

	if (fd < 0)
		return -1;
	n = write(fd, text, strlen(text));
	close(fd);
	return n < 0 ? -1 : 0;
}

static char *get(const char *path)
{
	static char b[32768];
	int fd = open(path, O_RDONLY | O_CLOEXEC), n = 0, r;

	while (fd >= 0 && (r = read(fd, b + n, sizeof(b) - 1 - n)) > 0)
		n += r;
	b[n] = 0;
	close(fd);
	return b;
}

static int load(void)
{
	int fd = open("/mod.ko", O_RDONLY | O_CLOEXEC), r = syscall(SYS_finit_module, fd, "", 0);

	close(fd);
	return r;
}

/* Closed sockets drop their module reference from timers. */
static int unload(void)
{
	for (int i = 0; i < 100; i++) {
		if (!syscall(SYS_delete_module, "tcp_cbcc", O_NONBLOCK))
			return 0;
		usleep(100000);
	}
	return -1;
}

/* Replace the root qdisc of lo with netem; all zero removes it. */
static int netem(unsigned delay_us, double loss, int ecn, unsigned long rate)
{
	struct { struct nlmsghdr n; struct tcmsg t; char b[256]; } q = {
		.n = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)), .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK },
		.t = { .tcm_family = AF_UNSPEC, .tcm_ifindex = 1, .tcm_parent = TC_H_ROOT, .tcm_handle = 0x10000 },
	};
	struct { struct nlmsghdr n; struct nlmsgerr e; char b[512]; } a;
	int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), add = delay_us || loss || rate;
	char *p = (char *)&q;

	q.n.nlmsg_type = add ? RTM_NEWQDISC : RTM_DELQDISC;
	if (add) {
		struct tc_netem_qopt o = { .latency = delay_us * 1000 / 64, .limit = 4000,
					   .loss = loss * 4294967295.0 };
		__s64 ns = delay_us * 1000LL;
		struct tc_netem_rate r = { .rate = rate };
		struct rtattr *x, *opt;

		q.n.nlmsg_flags |= NLM_F_CREATE | NLM_F_REPLACE;
#define ATTR(t, d, l) do { x = (void *)(p + NLMSG_ALIGN(q.n.nlmsg_len)); x->rta_type = t; \
		x->rta_len = RTA_LENGTH(l); memcpy(RTA_DATA(x), d, l); \
		q.n.nlmsg_len = NLMSG_ALIGN(q.n.nlmsg_len) + RTA_ALIGN(x->rta_len); } while (0)
		ATTR(TCA_KIND, "netem", 6);
		ATTR(TCA_OPTIONS, &o, sizeof(o));
		opt = x;
		ATTR(TCA_NETEM_LATENCY64, &ns, sizeof(ns));
		if (rate)
			ATTR(TCA_NETEM_RATE, &r, sizeof(r));
		if (ecn)
			ATTR(TCA_NETEM_ECN, &ecn, sizeof(ecn));
		opt->rta_len = p + q.n.nlmsg_len - (char *)opt;
	}
	if (send(fd, &q, q.n.nlmsg_len, 0) < 0 || recv(fd, &a, sizeof(a), 0) < 0)
		a.e.error = -errno;
	close(fd);
	errno = -a.e.error;
	return a.e.error ? -1 : 0;
}

static int setcc(int fd, const char *name)
{
	return setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, name, strlen(name));
}

static int setopt(int fd, const void *v, int len)
{
	return setsockopt(fd, IPPROTO_IP, CBCC_OPT, v, len);
}

static int state(int fd, struct cbcc_state *st)
{
	socklen_t len = sizeof(*st);

	memset(st, 0, sizeof(*st));
	return getsockopt(fd, IPPROTO_IP, CBCC_OPT, st, &len);
}

static int pair(int family, int *c, int *s)
{
	struct sockaddr_storage a = { .ss_family = family };
	socklen_t len = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
	int l = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0), r;

	if (family == AF_INET)
		((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	else
		((struct sockaddr_in6 *)&a)->sin6_addr = in6addr_loopback;
	*c = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
	r = bind(l, (void *)&a, len) || listen(l, 8) || getsockname(l, (void *)&a, &len) ||
	    connect(*c, (void *)&a, len) || (*s = accept(l, NULL, NULL)) < 0;
	close(l);
	return r;
}

/* Send on c for `secs`; returns bytes per second received after `skip` seconds. */
static double pump(int c, int s, double secs, double skip)
{
	static char buf[65536];
	double t0 = now(), rate = 0;
	int p[2];
	pid_t pid;

	if (pipe(p))
		return 0;
	pid = fork();
	if (!pid) {
		double first = 0, last = 0, bytes = 0;
		long n;

		/* The writer can stop just before the deadline with no data left
		 * in flight. It keeps c open to inspect CC state after the test. */
		struct pollfd rx = { .fd = s, .events = POLLIN };
		close(c);
		while (now() < t0 + secs && poll(&rx, 1, 250) >= 0) {
			if (!rx.revents)
				continue;
			n = read(s, buf, sizeof(buf));
			if (n <= 0)
				break;
			double t = now();

			if (t - t0 < skip)
				continue;
			if (!first)
				first = t;
			else
				bytes += n;
			last = t;
			if (t - t0 > secs)
				break;
		}
		rate = last > first ? bytes / (last - first) : 0;
		if (write(p[1], &rate, sizeof(rate)) < 0)
			_exit(1);
		while (read(s, buf, sizeof(buf)) > 0)
			;
		_exit(0);
	}
	fcntl(c, F_SETFL, O_NONBLOCK);
	while (now() - t0 < secs)
		if (write(c, buf, sizeof(buf)) < 0)
			usleep(500);
	close(p[1]);
	if (read(p[0], &rate, sizeof(rate)) != sizeof(rate))
		rate = 0;
	close(p[0]);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	return rate;
}

static struct cbcc_opt opt(__u64 scope, __u64 gen, int warm)
{
	return (struct cbcc_opt){ .scope = scope, .generation = gen, .flags = warm ? CBCC_F_WARM : 0 };
}

static void functional(void)
{
	struct cbcc_state st;
	struct cbcc_opt o;
	struct cbcc_opt_v2 v;
	int c, s, bad;
	char what[96];
	double r;

	for (int i = 0; i < 8; i++) {
		int f = i & 1 ? AF_INET6 : AF_INET;

		check(!pair(f, &c, &s) && !setcc(c, names[i / 2]), "select profile");
		r = pump(c, s, 0.6, 0.1);
		check(!state(c, &st) && st.bw && (st.wstate & 2) && r > 1e6, "transfer and state");
		printf("info  %s ipv%d %.0f MB/s mode %u cwnd %u startup gain %u\n", names[i / 2],
		       f == AF_INET ? 4 : 6, r / 1e6, st.mode, st.cwnd, st.active.startup_pacing_gain);
		close(c);
		close(s);
	}
	check(strstr(get("/proc/calibox_cc"), "history ipv4") && strstr(get("/proc/calibox_cc"), "history ipv6"),
	      "history learned for both families");

	/* Overrides: set before the algorithm, tied to one profile. */
	v = (struct cbcc_opt_v2){ .base = opt(1, 1, 1), .bbr = { .profile = CBCC_PROFILE_AGGRESSIVE,
		.mask = CBCC_BIT(warm_cwnd_cap) | CBCC_BIT(ecn_classic_cut_pct) } };
	v.bbr.values.warm_cwnd_cap = 768;
	check(!pair(AF_INET, &c, &s) && !setopt(c, &v, sizeof(v)) && !setcc(c, "cb_bbr_aggr") && !state(c, &st) &&
	      st.active.warm_cwnd_cap == 768 && st.active.ecn_classic_cut_pct == 0 &&
	      st.active.startup_pacing_gain == 896 && (st.flags & 0x10), "overrides applied, explicit zero kept");
	/* calibox restarts the model by switching away and back. */
	v.bbr.values.warm_cwnd_cap = 100;
	check(!setopt(c, &v, sizeof(v)) && !setcc(c, "cubic") && !setcc(c, "cb_bbr_aggr") && !state(c, &st) &&
	      st.active.warm_cwnd_cap == 100, "overrides survive a restart");
	check(!setopt(c, &v, sizeof(v)) && !setcc(c, "cubic") && !setcc(c, "cb_bbr") && !state(c, &st) &&
	      st.active.warm_cwnd_cap == 384 && !(st.flags & 0x10), "overrides of another profile ignored");
	o = opt(1, 1, 1);
	check(!setopt(c, &v, sizeof(v)) && !setopt(c, &o, sizeof(o)) && !setcc(c, "cubic") &&
	      !setcc(c, "cb_bbr_aggr") && !state(c, &st) && st.active.warm_cwnd_cap == 1536,
	      "plain option clears overrides");
	memset(&o, 0, sizeof(o));
	check(!setopt(c, &v, sizeof(v)) && !setopt(c, &o, sizeof(o)) && !setcc(c, "cubic") &&
	      !setcc(c, "cb_bbr_aggr") && !state(c, &st) && st.active.warm_cwnd_cap == 1536 && (st.wstate & 2),
	      "all-zero option resets");
	o = opt(1, 1, 0);
	check(!setopt(c, &o, sizeof(o)) && !setcc(c, "cubic") && !setcc(c, "cb_bbr") && !state(c, &st) && !st.wstate,
	      "warm start off");
	close(c);
	close(s);

	o = opt(1, 1, 0);
	check(!pair(AF_INET6, &c, &s) && !setopt(c, &o, sizeof(o)) && !setcc(c, "cb_bbr") && !state(c, &st) &&
	      !st.wstate, "options on an IPv6 socket");
	close(c);
	close(s);

	/* Malformed input. */
	check(!pair(AF_INET, &c, &s), "pair");
	o = opt(1, 1, 1);
	bad = !setopt(c, &o, 12) || !setopt(c, &o, sizeof(o) - 1) || !setopt(c, NULL, sizeof(o));
	o.brutal_rate = 1;
	bad |= !setopt(c, &o, sizeof(o));
	v.bbr.profile = 9;
	bad |= !setopt(c, &v, sizeof(v));
	v.bbr.profile = 0;
	v.bbr.mask = ~0U;
	bad |= !setopt(c, &v, sizeof(v));
	v.bbr.mask = CBCC_BIT(ecn_classic_cut_pct);
	v.bbr.values.ecn_classic_cut_pct = 91;
	bad |= !setopt(c, &v, sizeof(v));
	bad |= !state(c, &st); /* cubic socket has no state */
	check(!bad, "malformed options rejected");
	close(c);
	close(s);
	c = socket(AF_INET, SOCK_DGRAM, 0);
	o = opt(1, 1, 1);
	check(setopt(c, &o, sizeof(o)) && errno == ENOPROTOOPT, "UDP socket refused");
	close(c);

	/* Live tuning. */
	check(!put("/proc/calibox_cc", "insane warm_cwnd_cap 77\n") && !pair(AF_INET, &c, &s) &&
	      !setcc(c, "cb_bbr_insane") && !state(c, &st) && st.active.warm_cwnd_cap == 77, "live tuning");
	check(!put("/proc/calibox_cc", "reset") && !state(c, &st) && st.active.warm_cwnd_cap == 0, "tuning reset");
	check(put("/proc/calibox_cc", "insane warm_rounds 256") && put("/proc/calibox_cc", "x y 1") &&
	      put("/proc/calibox_cc", ""), "bad tuning rejected");
	close(c);
	close(s);
	snprintf(what, sizeof(what), "history forgotten");
	check(!put("/proc/calibox_cc", "forget") && !strstr(get("/proc/calibox_cc"), "history"), what);

	if (!fork()) {
		if (setgid(10000) || setuid(10000) || pair(AF_INET, &c, &s))
			_exit(1);
		o = opt(5, 5, 1);
		_exit(setopt(c, &o, sizeof(o)) || setcc(c, "cb_bbr") || state(c, &st) || !st.wstate);
	}
	wait(&bad);
	check(!bad, "unprivileged options and selection");
	bad = 0;
	if (!fork()) {
		if (setgid(10000) || setuid(10000))
			_exit(1);
		_exit(open("/proc/calibox_cc", O_RDONLY) >= 0);
	}
	wait(&bad);
	check(!bad, "tuning file closed to apps");
}

static double run(const char *cc, const struct cbcc_opt_v2 *v, int len, double secs, struct cbcc_state *st)
{
	int c, s;
	double r;

	if (pair(AF_INET, &c, &s) || (len && setopt(c, v, len)) || setcc(c, cc)) {
		check(0, cc);
		return 0;
	}
	r = pump(c, s, secs, 0.5);
	state(c, st);
	close(c);
	close(s);
	usleep(300000);
	return r / 1e6;
}

static void network(void)
{
	struct cbcc_state st;
	struct cbcc_opt_v2 v = { .base = opt(7, 1, 0) };
	const int B = sizeof(v.base);
	double cubic, bbr, r, on, off;
	int c, s;

	/* 12.5 MB/s bottleneck, 20 ms RTT */
	check(!netem(10000, 0, 0, 12500000), "netem 100 Mbit/s, 20 ms");
	bbr = run("cb_bbr", &v, B, 4, &st);
	printf("info  clean: cb_bbr %.1f MB/s, min_rtt %u us\n", bbr, st.min_rtt_us);
	check(bbr > 10 && st.min_rtt_us > 15000 && (st.flags & 0x40), "fills a clean link");

	/* Warm start: learn, reuse, and separate by generation. */
	v.base = opt(8, 1, 1);
	run("cb_bbr", &v, B, 3, &st);
	usleep(200000);
	check(!pair(AF_INET, &c, &s) && !setopt(c, &v, B) && !setcc(c, "cb_bbr") && !state(c, &st),
	      "second connection");
	printf("info  warm: cwnd %u, pacing %.1f MB/s, target %.1f MB/s\n", st.cwnd, st.pacing / 1e6,
	       st.warm_target / 1e6);
	check((st.wstate & 7) == 7 && st.cwnd > 40, "warm start from history");
	close(c);
	close(s);
	v.base = opt(8, 2, 1);
	check(!pair(AF_INET, &c, &s) && !setopt(c, &v, B) && !setcc(c, "cb_bbr") && !state(c, &st) &&
	      st.wstate == 2 && st.cwnd <= 10, "new network generation starts cold");
	close(c);
	close(s);

	v.base = opt(9, 1, 0);
	check(!netem(10000, 0.01, 0, 12500000), "netem 1% loss");
	cubic = run("cubic", &v, 0, 4, &st);
	bbr = run("cb_bbr", &v, B, 4, &st);
	printf("info  1%% loss: cubic %.1f MB/s, cb_bbr %.1f MB/s\n", cubic, bbr);
	check(bbr > cubic * 1.5, "cb_bbr beats cubic under loss");

	v.base.brutal_rate = 5000000;
	v.base.brutal_gain = 20;
	r = run("cb_brutal", &v, B, 4, &st);
	printf("info  1%% loss: cb_brutal %.2f MB/s of 5.00\n", r);
	check(r > 4.4 && r < 5.4, "cb_brutal holds its rate");

	/* netem marks instead of dropping when ECN was negotiated. */
	check(!put("/proc/sys/net/ipv4/tcp_ecn", "1") && !netem(10000, 0.02, 1, 12500000), "ECN marking 2%");
	v = (struct cbcc_opt_v2){ .base = opt(10, 1, 0) };
	on = run("cb_bbr", &v, B, 4, &st);
	check((st.flags & 0x20) && st.delivered_ce, "CE marks seen");
	printf("info  ECN: %u packets marked, %.1f MB/s\n", st.delivered_ce, on);
	v.bbr.mask = CBCC_BIT(ecn_classic_cut_pct) | CBCC_BIT(ecn_factor_pct) | CBCC_BIT(ecn_thresh_pct);
	off = run("cb_bbr", &v, sizeof(v), 4, &st);
	printf("info  ECN response off: %.1f MB/s\n", off);
	check(st.delivered_ce && off > on, "marks slow the sender only when enabled");
	netem(0, 0, 0, 0);
}

/* A connection to 127.0.1.n without options, as other apps make when cb_bbr is
 * the system default, long enough to enter the history. */
static int other_app(int n)
{
	static char buf[1 << 20];
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000100 + n) };
	socklen_t len = sizeof(a);
	int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0), s, r;
	long left = 4 * sizeof(buf);
	pid_t pid;

	r = bind(l, (void *)&a, len) || listen(l, 1) || getsockname(l, (void *)&a, &len) ||
	    connect(c, (void *)&a, len) || (s = accept(l, NULL, NULL)) < 0 || setcc(c, "cb_bbr");
	close(l);
	if (r)
		return -1;
	pid = fork();
	if (!pid) {
		close(c);
		while (read(s, buf, sizeof(buf)) > 0)
			;
		_exit(0);
	}
	close(s);
	while (left > 0 && (r = write(c, buf, sizeof(buf))) > 0)
		left -= r;
	close(c);
	waitpid(pid, NULL, 0);
	return 0;
}

static int history_lines(void)
{
	int n = 0;

	for (char *p = get("/proc/calibox_cc"); (p = strstr(p, "history ")); p++)
		n++;
	return n;
}

/* Long-lived connections and many destinations. */
static void paths(void)
{
	static char buf[65536];
	struct cbcc_state st;
	struct cbcc_opt o = opt(20, 1, 0);
	int c, s, bad = 0, samples = 0, probing = 0;
	pid_t pid;

	/* One second of data every 6.5 s must not start with ProbeRTT. */
	check(!netem(10000, 0, 0, 12500000), "netem 100 Mbit/s, 20 ms");
	check(!pair(AF_INET, &c, &s) && !setopt(c, &o, sizeof(o)) && !setcc(c, "cb_bbr"), "burst connection");
	pid = fork();
	if (!pid) {
		close(c);
		while (read(s, buf, sizeof(buf)) > 0)
			;
		_exit(0);
	}
	close(s);
	fcntl(c, F_SETFL, O_NONBLOCK);
	for (int i = 0; i < 4; i++) {
		int hit = 0, all = 0;

		for (double t0 = now(), next = t0; now() - t0 < 1;) {
			if (write(c, buf, sizeof(buf)) < 0)
				usleep(500);
			if (now() < next)
				continue;
			next += 0.01;
			all++;
			hit += !state(c, &st) && st.mode == 3;
		}
		printf("info  burst %d: ProbeRTT in %d of %d samples, min_rtt %u us\n", i, hit, all, st.min_rtt_us);
		if (i) {
			samples += all;
			probing += hit;
		}
		usleep(5500000);
	}
	close(c);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	check(samples > 100 && !probing, "bursts do not start in ProbeRTT");

	/* The history of a calibox path outlives the traffic of other apps. */
	o = opt(21, 1, 1);
	run("cb_bbr", (void *)&o, sizeof(o), 3, &st);
	netem(0, 0, 0, 0);
	for (int i = 1; i <= 200; i++)
		bad |= other_app(i);
	printf("info  %d paths in the history\n", history_lines());
	check(!bad && history_lines() > 100, "other apps fill the history");
	check(!netem(10000, 0, 0, 12500000) && !pair(AF_INET, &c, &s) && !setopt(c, &o, sizeof(o)) &&
	      !setcc(c, "cb_bbr") && !state(c, &st), "calibox connection");
	printf("info  after other apps: wstate %u, cwnd %u\n", st.wstate, st.cwnd);
	check((st.wstate & 7) == 7, "calibox history kept");
	close(c);
	close(s);
	netem(0, 0, 0, 0);
}

/* What Android and `ss -K` do to a connection. */
static int destroy(const struct sockaddr_in *local, const struct sockaddr_in *peer)
{
	struct { struct nlmsghdr n; struct inet_diag_req_v2 r; } q = {
		.n = { .nlmsg_len = sizeof(q), .nlmsg_type = SOCK_DESTROY, .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK },
		.r = { .sdiag_family = AF_INET, .sdiag_protocol = IPPROTO_TCP, .idiag_states = -1,
		       .id = { .idiag_sport = local->sin_port, .idiag_dport = peer->sin_port,
			       .idiag_src = { local->sin_addr.s_addr }, .idiag_dst = { peer->sin_addr.s_addr },
			       .idiag_cookie = { INET_DIAG_NOCOOKIE, INET_DIAG_NOCOOKIE } } },
	};
	struct { struct nlmsghdr n; struct nlmsgerr e; char b[512]; } a = { .e.error = -EIO };
	int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG);

	if (send(fd, &q, sizeof(q), 0) < 0 || recv(fd, &a, sizeof(a), 0) < 0)
		a.e.error = -errno;
	close(fd);
	errno = -a.e.error;
	return a.e.error ? -1 : 0;
}

static int refs(void) { return atoi(get("/sys/module/tcp_cbcc/refcnt")); }

static int helper(void)
{
	int st;

	if (!fork()) {
		execl("/release", "release", NULL);
		_exit(127);
	}
	wait(&st);
	return st;
}

/* Unload under open connections, including ones that never end by themselves. */
static void release(void)
{
	static char buf[65536];
	struct sockaddr_in a, b;
	socklen_t len = sizeof(a);
	int c, s, l, idle, bad = 0, st, p[2];
	long sent = 0, got = 0;
	char name[16] = "";
	pid_t pid;

	mkdir("/sys", 0755);
	check(!mount("sysfs", "/sys", "sysfs", 0, NULL), "sysfs");
	for (int i = 0; i < 40; i++) {
		int f;

		bad |= pair(AF_INET, &c, &s) || setcc(c, names[i % 5]);
		fcntl(c, F_SETFL, O_NONBLOCK);
		while ((f = write(c, buf, sizeof(buf))) > 0)
			;
		bad |= getsockname(c, (void *)&a, &len) || getpeername(c, (void *)&b, &len);
		close(c); /* FIN-WAIT-1 against a full receive window */
		usleep(1000);
		bad |= destroy(&a, &b);
	}
	check(!bad, "40 closing connections destroyed");
	sleep(3);
	printf("info  %d references without an owner\n", refs());
	check(refs() == 40 && syscall(SYS_delete_module, "tcp_cbcc", O_NONBLOCK), "they hold the module");

	/* Another process: a transfer, a listener with a waiting child, unused sockets. */
	check(!pipe(p) && !pair(AF_INET, &c, &s) && !setcc(c, "cb_bbr_aggr"), "live transfer");
	pid = fork();
	if (!pid) {
		struct sockaddr_in in = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };

		l = socket(AF_INET, SOCK_STREAM, 0);
		idle = socket(AF_INET, SOCK_STREAM, 0);
		setcc(l, "cb_bbr");
		setcc(idle, "cb_brutal");
		if (bind(l, (void *)&in, len) || listen(l, 4) || getsockname(l, (void *)&in, &len) ||
		    connect(socket(AF_INET, SOCK_STREAM, 0), (void *)&in, len))
			_exit(1);
		close(s);
		for (double t0 = now(); now() - t0 < 4;) {
			for (int i = 0; i < 65536; i++)
				buf[i] = (sent + i) % 251;
			for (int o = 0, r; o < 65536; o += r)
				if ((r = write(c, buf + o, 65536 - o)) < 0)
					_exit(2);
			sent += 65536;
		}
		if (write(p[1], &sent, sizeof(sent)) < 0)
			_exit(3);
		shutdown(c, SHUT_WR);
		pause();
	}
	close(c);
	{
		pid_t ctl = fork();

		if (!ctl) {
			sleep(1);
			close(s);
			check(refs() >= 44, "live sockets hold the module");
			check(!put("/proc/sys/net/ipv4/tcp_congestion_control", "cb_bbr") &&
			      put("/proc/calibox_cc", "release") && errno == EBUSY, "refused while it is the default");
			check(!put("/proc/sys/net/ipv4/tcp_congestion_control", "cubic"), "default cubic");
			check(!put("/proc/calibox_cc", "release"), "release");
			printf("info  %d references left for the helper\n", refs());
			check(refs() == 2, "only the listener and the unused socket are left");
			check(!helper() && !refs(), "helper");
			check(!syscall(SYS_delete_module, "tcp_cbcc", O_NONBLOCK), "unload at once");
			_exit(failed);
		}
		for (int r; (r = read(s, buf, sizeof(buf))) > 0; got += r)
			for (int i = 0; i < r; i++)
				bad |= buf[i] != (char)((got + i) % 251);
		waitpid(ctl, &st, 0);
		failed += !!st;
	}
	if (read(p[0], &sent, sizeof(sent)) != sizeof(sent))
		sent = -1;
	printf("info  %ld MB sent across the unload\n", sent >> 20);
	check(!bad && sent == got && sent > 0, "transfer complete and intact");
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	close(s);
	check(!load(), "load again");
	check(!pair(AF_INET, &c, &s) && !setcc(c, "cb_bbr") && !setcc(c, "cubic") &&
	      !getsockopt(c, IPPROTO_TCP, TCP_CONGESTION, name, &len), "select after reload");
	close(c);
	close(s);
}

static void churn(unsigned seed, double until)
{
	static char buf[32768];

	srand(seed);
	while (now() < until) {
		struct linger rst = { 1, 0 };
		struct sockaddr none = { .sa_family = AF_UNSPEC };
		struct cbcc_state st;
		struct cbcc_opt_v2 v = { .base = opt(rand() % 40, rand() % 3, rand() & 1) };
		int c, s;

		if (pair(rand() & 1 ? AF_INET : AF_INET6, &c, &s))
			continue;
		fcntl(c, F_SETFL, O_NONBLOCK);
		fcntl(s, F_SETFL, O_NONBLOCK);
		for (int i = rand() % 60; i > 0; i--) {
			int fd = rand() & 1 ? c : s;

			switch (rand() % 8) {
			case 0: setcc(fd, names[rand() % 5]); break;
			case 1: setcc(fd, "cubic"); break;
			case 2:
				v.bbr.profile = rand() % 4;
				v.bbr.mask = CBCC_BIT(warm_rounds);
				v.bbr.values.warm_rounds = rand() % 200;
				setopt(fd, &v, rand() & 1 ? sizeof(v) : sizeof(v.base));
				break;
			case 3: state(fd, &st); break;
			default:
				if (write(fd, buf, rand() % sizeof(buf)) < 0 || read(fd == c ? s : c, buf, sizeof(buf)) < 0)
					;
			}
		}
		if (rand() % 3 == 0)
			setsockopt(c, SOL_SOCKET, SO_LINGER, &rst, sizeof(rst));
		if (rand() % 4 == 0)
			connect(s, &none, sizeof(none));
		if (rand() % 4 == 0) {
			/* Children of a listener inherit the algorithm. */
			int l = socket(AF_INET, SOCK_STREAM, 0), a, b;
			struct sockaddr_in in = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
			socklen_t len = sizeof(in);

			setopt(l, &v.base, sizeof(v.base));
			setcc(l, names[rand() % 5]);
			if (!bind(l, (void *)&in, len) && !listen(l, 4) && !getsockname(l, (void *)&in, &len)) {
				a = socket(AF_INET, SOCK_STREAM, 0);
				if (!connect(a, (void *)&in, len) && (rand() & 1)) {
					b = accept(l, NULL, NULL);
					if (write(b, buf, 20000) < 0)
						;
					close(b);
				}
				close(a);
			}
			close(l);
		}
		close(c);
		close(s);
	}
	_exit(0);
}

static void stress(void)
{
	put("/proc/sys/net/ipv4/tcp_ecn", "1");
	for (int round = 1; round <= 6; round++) {
		int st, bad = 0;
		double until = now() + 4;

		check(round == 1 || !load(), "load");
		check(!netem(500, 0.01, round & 1, 0), "netem");
		for (int i = 0; i < 24; i++)
			if (!fork())
				churn(round * 100 + i, until);
		while (now() < until) {
			put("/proc/calibox_cc", "standard warm_rounds 9");
			get("/proc/calibox_cc");
			put("/proc/calibox_cc", now() - (int)now() > 0.5 ? "forget" : "reset");
			if (round > 2)
				put("/proc/calibox_cc", "release");
			usleep(2000);
		}
		while (wait(&st) > 0)
			bad |= st;
		check(!bad, "24 processes of connection churn");
		netem(0, 0, 0, 0);
		check(!unload(), "unload after churn");
	}
	check(!load(), "load again");
}

int main(int argc, char **argv)
{
	struct ifreq ifr = { .ifr_name = "lo" };
	const char *mode = argc > 1 ? argv[1] : "functional";
	int fd;

	mknod("/dev/console", S_IFCHR | 0600, makedev(5, 1));
	fd = open("/dev/console", O_RDWR);
	for (int i = 0; i < 3; i++)
		dup2(fd, i);
	setvbuf(stdout, NULL, _IONBF, 0);
	signal(SIGPIPE, SIG_IGN);
	mkdir("/proc", 0755);
	mount("proc", "/proc", "proc", 0, NULL);
	put("/proc/sys/kernel/panic_on_oops", "1");
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	ifr.ifr_mtu = 1500;
	check(!ioctl(fd, SIOCSIFMTU, &ifr), "mtu 1500");
	ifr.ifr_flags = IFF_UP;
	check(!ioctl(fd, SIOCSIFFLAGS, &ifr), "loopback up");
	close(fd);
	printf("mode %s\n", mode);
	check(!load(), "load");
	for (int i = 0; i < 5; i++)
		check(!!strstr(get("/proc/sys/net/ipv4/tcp_available_congestion_control"), names[i]), names[i]);
	if (!strcmp(mode, "network"))
		network();
	else if (!strcmp(mode, "paths"))
		paths();
	else if (!strcmp(mode, "release"))
		release();
	else if (!strcmp(mode, "stress"))
		stress();
	else
		functional();
	check(!unload(), "final unload");
	printf("RESULT %s\n", failed ? "FAIL" : "PASS");
	reboot(RB_POWER_OFF);
}
