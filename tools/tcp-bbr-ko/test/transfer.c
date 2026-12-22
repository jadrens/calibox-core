// SPDX-License-Identifier: GPL-2.0
/* One 16 MiB loopback transfer over bbr as uid 2000 (shell). Run as root. */
#include <arpa/inet.h>
#include <grp.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define BYTES (16L << 20)
static char buf[65536];

int main(void)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(a);
	gid_t inet = 3003;
	unsigned int info[5] = { 0 };
	char name[16] = "";
	long left = BYTES, got = 0, n;
	int l, c, s, st;

	alarm(20);
	if (setgroups(1, &inet) || setgid(2000) || setuid(2000))
		return perror("drop root"), 1;
	l = socket(AF_INET, SOCK_STREAM, 0);
	c = socket(AF_INET, SOCK_STREAM, 0);
	if (bind(l, (void *)&a, len) || listen(l, 1) || getsockname(l, (void *)&a, &len))
		return perror("listen"), 1;
	if (setsockopt(c, IPPROTO_TCP, TCP_CONGESTION, "bbr", 3))
		return perror("select bbr"), 1;
	if (connect(c, (void *)&a, len) || (s = accept(l, NULL, NULL)) < 0)
		return perror("connect"), 1;
	if (!fork()) {
		close(c);
		while ((n = read(s, buf, sizeof(buf))) > 0)
			got += n;
		_exit(got != BYTES);
	}
	close(s);
	for (; left > 0; left -= n)
		if ((n = write(c, buf, left < (long)sizeof(buf) ? left : (long)sizeof(buf))) <= 0)
			return perror("write"), 1;
	len = sizeof(name);
	getsockopt(c, IPPROTO_TCP, TCP_CONGESTION, name, &len);
	len = sizeof(info);
	getsockopt(c, IPPROTO_TCP, TCP_CC_INFO, info, &len);
	close(c);
	wait(&st);
	printf("cc=%s bw=%u min_rtt_us=%u received=%s\n", name, info[0], info[2], st ? "FAIL" : "ok");
	return st || strcmp(name, "bbr") || !info[0];
}
