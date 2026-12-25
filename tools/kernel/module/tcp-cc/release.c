// SPDX-License-Identifier: GPL-2.0
/* Move the open sockets of every process from one algorithm to the system
 * default, so that the module can be unloaded. Connections stay open.
 *   release [PREFIX]    names starting with PREFIX, default cb_
 * Run as root. Sockets without a process are left to /proc/calibox_cc. */
#include <ctype.h>
#include <dirent.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif

int main(int argc, char **argv)
{
	const char *prefix = argc > 1 ? argv[1] : "cb_";
	char to[16] = "", path[300], link[64];
	int moved = 0, failed = 0, denied = 0;
	struct dirent *p, *d;
	DIR *procs, *fds;
	FILE *f = fopen("/proc/sys/net/ipv4/tcp_congestion_control", "r");

	if (!f || fscanf(f, "%15s", to) != 1) {
		perror("default algorithm");
		return 1;
	}
	fclose(f);
	if (!strncmp(to, prefix, strlen(prefix))) {
		fprintf(stderr, "%s is still the system default\n", to);
		return 1;
	}
	procs = opendir("/proc");
	while (procs && (p = readdir(procs))) {
		int pid = atoi(p->d_name), pidfd;

		if (!isdigit(p->d_name[0]) || pid == getpid())
			continue;
		snprintf(path, sizeof(path), "/proc/%d/fd", pid);
		fds = opendir(path);
		if (!fds)
			continue;
		pidfd = syscall(__NR_pidfd_open, pid, 0);
		while (pidfd >= 0 && (d = readdir(fds))) {
			char name[16] = "";
			socklen_t len = sizeof(name);
			ssize_t n;
			int fd;

			if (!isdigit(d->d_name[0]))
				continue;
			snprintf(path, sizeof(path), "/proc/%d/fd/%s", pid, d->d_name);
			n = readlink(path, link, sizeof(link) - 1);
			if (n < 7 || strncmp(link, "socket:", 7))
				continue;
			fd = syscall(__NR_pidfd_getfd, pidfd, atoi(d->d_name), 0);
			if (fd < 0) {
				denied++;
				continue;
			}
			if (!getsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, name, &len) &&
			    !strncmp(name, prefix, strlen(prefix))) {
				if (setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, to, strlen(to)))
					failed++;
				else
					moved++;
			}
			close(fd);
		}
		if (pidfd >= 0)
			close(pidfd);
		closedir(fds);
	}
	if (procs)
		closedir(procs);
	printf("%d sockets moved to %s, %d failed, %d not accessible\n", moved, to, failed, denied);
	return failed ? 1 : 0;
}
