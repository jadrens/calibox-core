/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * cbcc_bench.exe — Standalone TCP benchmark & SHA-256 integrity verifier for
 * tcp-cc-win.sys (stock Windows vs cb_bbr/cons/aggr/insane vs max_pacing_rate
 * vs cb_brutal vs per-socket cbcc_opt_v2 bbr-overrides vs warm-start).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "include/cbcc_win_ioctl.h"

/* ----------------------------------------------------- Self-contained SHA-256 */

struct sha256_ctx {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t buf[64];
	size_t buflen;
};

static const uint32_t k256[64] = {
	0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
	0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
	0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
	0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
	0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
	0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
	0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
	0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

static inline uint32_t ror32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

static void sha256_block(struct sha256_ctx *c, const uint8_t b[64])
{
	uint32_t w[64];
	for (int i = 0; i < 16; i++) {
		w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
		       ((uint32_t)b[i * 4 + 2] << 8) | (uint32_t)b[i * 4 + 3];
	}
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	uint32_t a = c->state[0], bb = c->state[1], cc = c->state[2], d = c->state[3];
	uint32_t e = c->state[4], f = c->state[5], g = c->state[6], h = c->state[7];
	for (int i = 0; i < 64; i++) {
		uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + S1 + ch + k256[i] + w[i];
		uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
		uint32_t maj = (a & bb) ^ (a & cc) ^ (bb & cc);
		uint32_t t2 = S0 + maj;
		h = g; g = f; f = e; e = d + t1;
		d = cc; cc = bb; bb = a; a = t1 + t2;
	}
	c->state[0] += a; c->state[1] += bb; c->state[2] += cc; c->state[3] += d;
	c->state[4] += e; c->state[5] += f; c->state[6] += g; c->state[7] += h;
}

static void sha256_init(struct sha256_ctx *c)
{
	c->state[0] = 0x6a09e667U; c->state[1] = 0xbb67ae85U;
	c->state[2] = 0x3c6ef372U; c->state[3] = 0xa54ff53aU;
	c->state[4] = 0x510e527fU; c->state[5] = 0x9b05688cU;
	c->state[6] = 0x1f83d9abU; c->state[7] = 0x5be0cd19U;
	c->bitlen = 0;
	c->buflen = 0;
}

static void sha256_update(struct sha256_ctx *c, const uint8_t *data, size_t len)
{
	c->bitlen += (uint64_t)len * 8ULL;
	while (len > 0) {
		size_t take = 64 - c->buflen;
		if (take > len) take = len;
		memcpy(c->buf + c->buflen, data, take);
		c->buflen += take;
		data += take;
		len -= take;
		if (c->buflen == 64) {
			sha256_block(c, c->buf);
			c->buflen = 0;
		}
	}
}

static void sha256_final_hex(struct sha256_ctx *c, char hex[65])
{
	c->buf[c->buflen++] = 0x80;
	if (c->buflen > 56) {
		memset(c->buf + c->buflen, 0, 64 - c->buflen);
		sha256_block(c, c->buf);
		c->buflen = 0;
	}
	memset(c->buf + c->buflen, 0, 56 - c->buflen);
	for (int i = 0; i < 8; i++)
		c->buf[56 + i] = (uint8_t)(c->bitlen >> (56 - i * 8));
	sha256_block(c, c->buf);
	static const char hx[] = "0123456789abcdef";
	for (int i = 0; i < 8; i++) {
		uint32_t v = c->state[i];
		for (int j = 0; j < 8; j++)
			hex[i * 8 + j] = hx[(v >> (28 - j * 4)) & 0xFU];
	}
	hex[64] = '\0';
}

/* ----------------------------------------------------- Override Field Parsing */

struct ov_field {
	const char *name;
	size_t off;
};

#define F(n) { #n, offsetof(struct cbcc_profile, n) }
static const struct ov_field g_ov_fields[] = {
	F(startup_pacing_gain), F(startup_cwnd_gain), F(drain_gain), F(cwnd_gain),
	F(probe_up_gain), F(probe_down_gain), F(full_bw_thresh), F(full_bw_cnt),
	F(startup_loss_pct), F(min_rtt_win_ms), F(probe_rtt_ms), F(extra_acked_gain),
	F(loss_thresh_pct), F(cwnd_min_target), F(warm_cwnd_cap), F(warm_rx_cwnd_cap),
	F(warm_pacing_pct), F(warm_bdp_pct), F(warm_rounds), F(downgrade_pct),
	F(ecn_factor_pct), F(ecn_thresh_pct), F(ecn_classic_cut_pct),
};
#undef F

static int apply_override_kv(struct cbcc_override *ov, const char *kv)
{
	const char *eq = strchr(kv, '=');
	if (!eq) return 0;
	char name[64];
	size_t nlen = (size_t)(eq - kv);
	if (nlen == 0 || nlen >= sizeof(name)) return 0;
	memcpy(name, kv, nlen);
	name[nlen] = '\0';
	uint32_t val = (uint32_t)strtoul(eq + 1, NULL, 0);

	for (size_t i = 0; i < sizeof(g_ov_fields) / sizeof(g_ov_fields[0]); i++) {
		if (strcmp(g_ov_fields[i].name, name) == 0) {
			uint32_t bit = 1U << (g_ov_fields[i].off / 4U);
			ov->mask |= bit;
			memcpy((uint8_t *)&ov->values + g_ov_fields[i].off, &val, sizeof(val));
			return 1;
		}
	}
	return 0;
}

static int parse_algo_name(const char *s, int *is_stock)
{
	*is_stock = 0;
	if (_stricmp(s, "stock") == 0) { *is_stock = 1; return 0; }
	if (_stricmp(s, "cb_bbr") == 0) return CBCC_ALGO_BBR;
	if (_stricmp(s, "cb_bbr_cons") == 0) return CBCC_ALGO_BBR_CONS;
	if (_stricmp(s, "cb_bbr_aggr") == 0) return CBCC_ALGO_BBR_AGGR;
	if (_stricmp(s, "cb_bbr_insane") == 0) return CBCC_ALGO_BBR_INSANE;
	if (_stricmp(s, "cb_brutal") == 0) return CBCC_ALGO_BRUTAL;
	return -1;
}

static double now_sec(void)
{
	static LARGE_INTEGER freq;
	if (!freq.QuadPart)
		QueryPerformanceFrequency(&freq);
	LARGE_INTEGER t;
	QueryPerformanceCounter(&t);
	return (double)t.QuadPart / (double)freq.QuadPart;
}

int main(int argc, char **argv)
{
	const char *host = "192.168.122.1";
	uint16_t port = 39401;
	const char *algo_str = "stock";
	uint64_t total_bytes = 16ULL * 1024ULL * 1024ULL;
	uint64_t max_rate = 0;
	uint64_t brutal_rate = 0;
	uint32_t brutal_gain = 20;
	int warm_flag = -1; /* -1 = default, 0 = off, 1 = on */
	int repeat = 1;
	int delay_ms = 200;
	struct cbcc_override ov;
	memset(&ov, 0, sizeof(ov));
	int has_ov = 0;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--host") == 0 && i + 1 < argc)
			host = argv[++i];
		else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc)
			port = (uint16_t)atoi(argv[++i]);
		else if (strcmp(argv[i], "--algo") == 0 && i + 1 < argc)
			algo_str = argv[++i];
		else if (strcmp(argv[i], "--mb") == 0 && i + 1 < argc)
			total_bytes = strtoull(argv[++i], NULL, 0) * 1024ULL * 1024ULL;
		else if (strcmp(argv[i], "--bytes") == 0 && i + 1 < argc)
			total_bytes = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--max-rate") == 0 && i + 1 < argc)
			max_rate = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--brutal-rate") == 0 && i + 1 < argc)
			brutal_rate = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--brutal-gain") == 0 && i + 1 < argc)
			brutal_gain = (uint32_t)strtoul(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--warm") == 0 && i + 1 < argc)
			warm_flag = atoi(argv[++i]);
		else if (strcmp(argv[i], "--repeat") == 0 && i + 1 < argc)
			repeat = atoi(argv[++i]);
		else if (strcmp(argv[i], "--delay-ms") == 0 && i + 1 < argc)
			delay_ms = atoi(argv[++i]);
		else if (strcmp(argv[i], "--override") == 0 && i + 1 < argc) {
			if (!apply_override_kv(&ov, argv[++i])) {
				fprintf(stderr, "Invalid --override: %s\n", argv[i]);
				return 2;
			}
			has_ov = 1;
		} else {
			fprintf(stderr, "Unknown arg: %s\n", argv[i]);
			return 2;
		}
	}

	int is_stock = 0;
	int algo = parse_algo_name(algo_str, &is_stock);
	if (algo < 0) {
		fprintf(stderr, "Unknown algo: %s\n", algo_str);
		return 2;
	}
	if (has_ov)
		ov.profile = (uint32_t)(algo < CBCC_PROFILES ? algo : 0);

	WSADATA wsa;
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
		fprintf(stderr, "WSAStartup failed\n");
		return 1;
	}

	struct sockaddr_in dst4;
	memset(&dst4, 0, sizeof(dst4));
	dst4.sin_family = AF_INET;
	dst4.sin_port = htons(port);
	if (inet_pton(AF_INET, host, &dst4.sin_addr) != 1) {
		fprintf(stderr, "Invalid IPv4 host: %s\n", host);
		WSACleanup();
		return 2;
	}

	const size_t chunk_sz = 65536;
	uint8_t *buf = (uint8_t *)malloc(chunk_sz);
	if (!buf) {
		fprintf(stderr, "OOM\n");
		return 1;
	}

	int overall_rc = 0;
	for (int run = 0; run < repeat; run++) {
		if (run > 0 && delay_ms > 0)
			Sleep((DWORD)delay_ms);

		SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (s == INVALID_SOCKET) {
			fprintf(stderr, "socket() failed: %d\n", WSAGetLastError());
			overall_rc = 1;
			break;
		}
		int sndbuf = 4 * 1024 * 1024;
		setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&sndbuf, sizeof(sndbuf));
		DWORD rcv_to = 30000;
		setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rcv_to, sizeof(rcv_to));

		struct sockaddr_in loc;
		memset(&loc, 0, sizeof(loc));
		loc.sin_family = AF_INET;
		loc.sin_addr.s_addr = INADDR_ANY;
		loc.sin_port = 0;
		if (bind(s, (struct sockaddr *)&loc, sizeof(loc)) != 0) {
			fprintf(stderr, "bind() failed: %d\n", WSAGetLastError());
			closesocket(s);
			overall_rc = 1;
			break;
		}
		int loc_len = sizeof(loc);
		getsockname(s, (struct sockaddr *)&loc, &loc_len);
		uint16_t local_port = ntohs(loc.sin_port);

		if (!is_stock) {
			HANDLE drv = CreateFileA(CBCC_WIN32_DEVICE_NAME_A,
						 GENERIC_READ | GENERIC_WRITE,
						 FILE_SHARE_READ | FILE_SHARE_WRITE,
						 NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
			if (drv == INVALID_HANDLE_VALUE) {
				fprintf(stderr, "Failed to open driver (err=%lu)\n",
					(unsigned long)GetLastError());
				closesocket(s);
				overall_rc = 1;
				break;
			}
			struct cbcc_win_socket_req req;
			memset(&req, 0, sizeof(req));
			req.version = CBCC_WIN_ABI_VERSION;
			req.algo = (uint32_t)algo;
			req.family = CBCC_WIN_AF_INET;
			req.local_port = local_port;
			req.remote_port = port;
			req.flags = CBCC_SOCK_F_ONESHOT | (has_ov ? CBCC_SOCK_F_HAS_OPT_V2 : 0);
			memcpy(req.remote_addr, &dst4.sin_addr, 4);
			req.max_pacing_rate = max_rate;
			req.opt.base.brutal_rate = brutal_rate;
			req.opt.base.brutal_gain = brutal_gain;
			if (warm_flag == 1)
				req.opt.base.flags |= CBCC_F_WARM;
			else if (warm_flag < 0)
				req.opt.base.flags |= CBCC_F_WARM; /* default warm enabled */
			if (has_ov)
				req.opt.bbr = ov;

			DWORD ret = 0;
			BOOL ok = DeviceIoControl(drv, IOCTL_CBCC_SET_SOCKET, &req, sizeof(req),
						  NULL, 0, &ret, NULL);
			DWORD err = GetLastError();
			CloseHandle(drv);
			if (!ok) {
				fprintf(stderr, "IOCTL_CBCC_SET_SOCKET failed: err=%lu\n",
					(unsigned long)err);
				closesocket(s);
				overall_rc = 1;
				break;
			}
		}

		double t0 = now_sec();
		if (connect(s, (struct sockaddr *)&dst4, sizeof(dst4)) != 0) {
			fprintf(stderr, "connect() failed: %d\n", WSAGetLastError());
			closesocket(s);
			overall_rc = 1;
			break;
		}

		struct sha256_ctx sha;
		sha256_init(&sha);
		uint64_t rng = 0x517cc1b727220a95ULL ^ ((uint64_t)(run + 1) * 0x9e3779b97f4a7c15ULL);
		uint64_t sent = 0;
		int send_err = 0;
		while (sent < total_bytes) {
			size_t n = chunk_sz;
			if (total_bytes - sent < n)
				n = (size_t)(total_bytes - sent);
			/* Fill with fast deterministic PRNG bytes */
			uint64_t *p64 = (uint64_t *)buf;
			for (size_t k = 0; k < n / 8; k++) {
				rng ^= rng << 13;
				rng ^= rng >> 7;
				rng ^= rng << 17;
				p64[k] = rng;
			}
			for (size_t k = (n / 8) * 8; k < n; k++)
				buf[k] = (uint8_t)(rng >> ((k & 7) * 8));
			sha256_update(&sha, buf, n);

			size_t off = 0;
			while (off < n) {
				int r = send(s, (const char *)(buf + off), (int)(n - off), 0);
				if (r <= 0) {
					fprintf(stderr, "send() failed at %llu bytes: %d\n",
						(unsigned long long)sent, WSAGetLastError());
					send_err = 1;
					break;
				}
				off += (size_t)r;
			}
			if (send_err)
				break;
			sent += n;
		}

		if (send_err) {
			closesocket(s);
			overall_rc = 1;
			break;
		}

		shutdown(s, SD_SEND);

		/* Read server SHA-256 verification reply: "OK <64hex> <bytes>\n" */
		char reply[256];
		memset(reply, 0, sizeof(reply));
		int rtot = 0;
		while (rtot < (int)sizeof(reply) - 1) {
			int r = recv(s, reply + rtot, (int)sizeof(reply) - 1 - rtot, 0);
			if (r <= 0)
				break;
			rtot += r;
			if (memchr(reply, '\n', (size_t)rtot))
				break;
		}
		double t1 = now_sec();
		closesocket(s);

		char client_hex[65];
		sha256_final_hex(&sha, client_hex);

		char srv_tag[16] = "", srv_hex[128] = "";
		unsigned long long srv_bytes = 0;
		int parsed = sscanf(reply, "%15s %127s %llu", srv_tag, srv_hex, &srv_bytes);
		int match = (parsed == 3 && strcmp(srv_tag, "OK") == 0 &&
			     srv_bytes == sent && _stricmp(srv_hex, client_hex) == 0);

		double dt = t1 - t0;
		double mbps = (dt > 0.0) ? ((double)sent * 8.0 / dt / 1e6) : 0.0;
		printf("RUN=%d ALGO=%s BYTES=%llu ELAPSED_MS=%.1f THROUGHPUT_MBPS=%.2f SHA256=%.16s.. MATCH=%s\n",
		       run + 1, algo_str, (unsigned long long)sent, dt * 1000.0, mbps,
		       client_hex, match ? "OK" : "FAIL");
		if (!match) {
			fprintf(stderr, "SHA256 MISMATCH! client=%s (%llu) server_reply='%s'\n",
				client_hex, (unsigned long long)sent, reply);
			overall_rc = 1;
		}
	}

	free(buf);
	WSACleanup();
	return overall_rc;
}
