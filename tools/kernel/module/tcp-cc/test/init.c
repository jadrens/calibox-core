// SPDX-License-Identifier: GPL-2.0
/* PID 1 of the QEMU test: load tcp_bbr.ko, push loopback TCP through it as an
 * unprivileged user, check unload rules, repeat, then power off. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/tcp.h>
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
#include <unistd.h>

#define CONNS 4
#define BYTES (16 << 20)
static int failed;

static void check(int ok, const char *what)
{
	printf("%s %s (errno %d)\n", ok ? "ok   " : "FAIL ", what, ok ? 0 : errno);
	failed += !ok;
}

static int load(void)
{
	int fd = open("/tcp_bbr.ko", O_RDONLY | O_CLOEXEC);
	int r = syscall(SYS_finit_module, fd, "", 0);
	int e = errno;

	close(fd);
	errno = e;
	return r;
}

static int unload(void)
{
	return syscall(SYS_delete_module, "tcp_bbr", O_NONBLOCK);
}

static int listed(void)
{
	char b[256] = "";
	int fd = open("/proc/sys/net/ipv4/tcp_available_congestion_control", O_RDONLY);

	if (fd < 0 || read(fd, b, sizeof(b) - 1) < 0)
		return 0;
	close(fd);
	return strstr(b, "bbr") != NULL;
}

/* One connection; `late` switches to bbr in the middle of the transfer. */
static int transfer(int late)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(a);
	int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0), s;
	static char buf[65536];
	long left = BYTES;
	pid_t reader;
	int st;

	if (bind(l, (void *)&a, len) || listen(l, 1) || getsockname(l, (void *)&a, &len))
		return 1;
	if (!late && setsockopt(c, IPPROTO_TCP, TCP_CONGESTION, "bbr", 3))
		return 2;
	if (connect(c, (void *)&a, len) || (s = accept(l, NULL, NULL)) < 0)
		return 3;
	reader = fork();
	if (!reader) {
		long got = 0, n;

		close(c);
		while ((n = read(s, buf, sizeof(buf))) > 0)
			got += n;
		_exit(got != BYTES);
	}
	close(s);
	while (left > 0) {
		long n = write(c, buf, left < (long)sizeof(buf) ? left : (long)sizeof(buf));

		if (n <= 0)
			return 4;
		left -= n;
		if (late && left < BYTES / 2) {
			if (setsockopt(c, IPPROTO_TCP, TCP_CONGESTION, "bbr", 3))
				return 5;
			late = 0;
		}
	}
	char name[16] = "";
	unsigned int info[5] = { 0 };

	len = sizeof(name);
	if (getsockopt(c, IPPROTO_TCP, TCP_CONGESTION, name, &len) || strcmp(name, "bbr"))
		return 6;
	len = sizeof(info);
	/* struct tcp_bbr_info: bw_lo, bw_hi, min_rtt, pacing_gain, cwnd_gain */
	if (getsockopt(c, IPPROTO_TCP, TCP_CC_INFO, info, &len) || len != sizeof(info) || !info[0])
		return 7;
	shutdown(c, SHUT_WR);
	close(c);
	return waitpid(reader, &st, 0) < 0 || st ? 8 : 0;
}

static int traffic(void)
{
	int bad = 0, st;

	for (int i = 0; i < CONNS; i++)
		if (!fork()) {
			if (setgid(10000) || setuid(10000))
				_exit(20);
			_exit(transfer(i & 1));
		}
	for (int i = 0; i < CONNS; i++) {
		wait(&st);
		if (st) {
			printf("connection failed, status %#x\n", st);
			bad = 1;
		}
	}
	return bad;
}

int main(void)
{
	struct ifreq ifr = { .ifr_name = "lo", .ifr_flags = IFF_UP };
	int fd, r;

	/* The initramfs has no device nodes, so PID 1 starts without stdio. */
	mknod("/dev/console", S_IFCHR | 0600, makedev(5, 1));
	fd = open("/dev/console", O_RDWR);
	for (r = 0; r < 3; r++)
		dup2(fd, r);
	setvbuf(stdout, NULL, _IONBF, 0);
	mkdir("/proc", 0755);
	mount("proc", "/proc", "proc", 0, NULL);
	fd = open("/proc/sys/kernel/panic_on_oops", O_WRONLY);
	check(fd >= 0 && write(fd, "1", 1) == 1, "panic_on_oops=1 as on the phone");
	close(fd);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	check(!ioctl(fd, SIOCSIFFLAGS, &ifr), "loopback up");
	check(!listed(), "bbr absent before load");
	for (int i = 1; i <= 10; i++) {
		printf("round %d\n", i);
		check(!load(), "load");
		check(listed(), "bbr listed");
		check(!traffic(), "4 unprivileged transfers, 2 switched mid-stream");
		fd = socket(AF_INET, SOCK_STREAM, 0);
		check(!setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "bbr", 3), "hold a bbr socket");
		r = unload();
		check(r && (errno == EAGAIN || errno == EWOULDBLOCK), "unload refused while in use");
		close(fd);
		/* Closed connections drop their reference from timers and RCU. */
		for (r = -1, fd = 0; r && fd < 50; fd++)
			if ((r = unload()))
				usleep(100000);
		check(!r, "unload");
		check(!listed(), "bbr gone");
		if (failed)
			break;
	}
	printf("RESULT %s\n", failed ? "FAIL" : "PASS");
	sync();
	reboot(RB_POWER_OFF);
}
