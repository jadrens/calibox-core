/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * cbcc_ctl.exe — Control CLI for standalone Windows WFP driver calibox_cc.sys.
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

static const char *const g_profile_names[CBCC_PROFILES] = {
	[CBCC_PROFILE_STANDARD] = "standard",
	[CBCC_PROFILE_CONSERVATIVE] = "conservative",
	[CBCC_PROFILE_AGGRESSIVE] = "aggressive",
	[CBCC_PROFILE_INSANE] = "insane",
};

static const char *const g_algo_names[CBCC_ALGO_COUNT] = {
	[CBCC_ALGO_BBR] = "cb_bbr",
	[CBCC_ALGO_BBR_CONS] = "cb_bbr_cons",
	[CBCC_ALGO_BBR_AGGR] = "cb_bbr_aggr",
	[CBCC_ALGO_BBR_INSANE] = "cb_bbr_insane",
	[CBCC_ALGO_BRUTAL] = "cb_brutal",
};

struct field_desc {
	const char *name;
	size_t off;
};

#define F(n) { #n, offsetof(struct cbcc_profile, n) }
static const struct field_desc g_fields[] = {
	F(startup_pacing_gain),
	F(startup_cwnd_gain),
	F(drain_gain),
	F(cwnd_gain),
	F(probe_up_gain),
	F(probe_down_gain),
	F(full_bw_thresh),
	F(full_bw_cnt),
	F(startup_loss_pct),
	F(min_rtt_win_ms),
	F(probe_rtt_ms),
	F(extra_acked_gain),
	F(loss_thresh_pct),
	F(cwnd_min_target),
	F(warm_default),
	F(warm_cwnd_cap),
	F(warm_rx_cwnd_cap),
	F(warm_pacing_pct),
	F(warm_bdp_pct),
	F(warm_rounds),
	F(downgrade_pct),
	F(ecn_factor_pct),
	F(ecn_thresh_pct),
	F(ecn_classic_cut_pct),
};
#undef F
#define NUM_FIELDS (sizeof(g_fields) / sizeof(g_fields[0]))

static HANDLE open_drv(void)
{
	HANDLE h = CreateFileA(CBCC_WIN32_DEVICE_NAME_A, GENERIC_READ | GENERIC_WRITE,
			       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
			       FILE_ATTRIBUTE_NORMAL, NULL);
	if (h == INVALID_HANDLE_VALUE) {
		fprintf(stderr, "Failed to open %s (err=%lu)\n", CBCC_WIN32_DEVICE_NAME_A,
			(unsigned long)GetLastError());
	}
	return h;
}

static int parse_profile(const char *s)
{
	for (int i = 0; i < CBCC_PROFILES; i++) {
		if (_stricmp(s, g_profile_names[i]) == 0)
			return i;
	}
	if (_stricmp(s, "std") == 0) return CBCC_PROFILE_STANDARD;
	if (_stricmp(s, "cons") == 0) return CBCC_PROFILE_CONSERVATIVE;
	if (_stricmp(s, "aggr") == 0) return CBCC_PROFILE_AGGRESSIVE;
	return -1;
}

static int parse_algo(const char *s)
{
	for (int i = 0; i < (int)CBCC_ALGO_COUNT; i++) {
		if (_stricmp(s, g_algo_names[i]) == 0)
			return i;
	}
	return -1;
}

static int find_field(const char *name)
{
	for (size_t i = 0; i < NUM_FIELDS; i++) {
		if (strcmp(g_fields[i].name, name) == 0)
			return (int)i;
	}
	return -1;
}

static uint32_t get_field_u32(const struct cbcc_profile *p, size_t idx)
{
	uint32_t v;
	memcpy(&v, (const uint8_t *)p + g_fields[idx].off, sizeof(v));
	return v;
}

static void set_field_u32(struct cbcc_profile *p, size_t idx, uint32_t v)
{
	memcpy((uint8_t *)p + g_fields[idx].off, &v, sizeof(v));
}

static int cmd_show(HANDLE h)
{
	for (uint32_t i = 0; i < CBCC_PROFILES; i++) {
		struct cbcc_win_profile_req req;
		memset(&req, 0, sizeof(req));
		req.profile_idx = i;
		DWORD ret = 0;
		if (!DeviceIoControl(h, IOCTL_CBCC_GET_PROFILE, &req, sizeof(req),
				     &req, sizeof(req), &ret, NULL)) {
			fprintf(stderr, "IOCTL_CBCC_GET_PROFILE(%u) failed: err=%lu\n",
				i, (unsigned long)GetLastError());
			return 1;
		}
		printf("[%s]\n", g_profile_names[i]);
		for (size_t f = 0; f < NUM_FIELDS; f++) {
			printf("  %-22s = %u\n", g_fields[f].name, get_field_u32(&req.profile, f));
		}
	}
	return 0;
}

static int cmd_set(HANDLE h, int argc, char **argv)
{
	if (argc < 4) {
		fprintf(stderr, "Usage: cbcc_ctl set <profile> <field>=<val> [...] | <field> <val>\n");
		return 2;
	}
	int prof = parse_profile(argv[2]);
	if (prof < 0) {
		fprintf(stderr, "Unknown profile: %s\n", argv[2]);
		return 2;
	}
	struct cbcc_win_profile_req req;
	memset(&req, 0, sizeof(req));
	req.profile_idx = (uint32_t)prof;
	DWORD ret = 0;
	if (!DeviceIoControl(h, IOCTL_CBCC_GET_PROFILE, &req, sizeof(req),
			     &req, sizeof(req), &ret, NULL)) {
		fprintf(stderr, "GET_PROFILE failed: err=%lu\n", (unsigned long)GetLastError());
		return 1;
	}

	for (int i = 3; i < argc; i++) {
		char key[64];
		const char *val_str = NULL;
		const char *eq = strchr(argv[i], '=');
		if (eq) {
			size_t klen = (size_t)(eq - argv[i]);
			if (klen >= sizeof(key)) {
				fprintf(stderr, "Field name too long: %s\n", argv[i]);
				return 2;
			}
			memcpy(key, argv[i], klen);
			key[klen] = '\0';
			val_str = eq + 1;
		} else if (i + 1 < argc) {
			snprintf(key, sizeof(key), "%s", argv[i]);
			val_str = argv[++i];
		} else {
			fprintf(stderr, "Missing value for %s\n", argv[i]);
			return 2;
		}
		int fi = find_field(key);
		if (fi < 0) {
			fprintf(stderr, "Unknown field: %s\n", key);
			return 2;
		}
		char *end = NULL;
		unsigned long long v = strtoull(val_str, &end, 0);
		if (!val_str[0] || (end && *end != '\0') || v > 0xFFFFFFFFULL) {
			fprintf(stderr, "Invalid uint32 value for %s: %s\n", key, val_str);
			return 2;
		}
		set_field_u32(&req.profile, (size_t)fi, (uint32_t)v);
	}

	if (!DeviceIoControl(h, IOCTL_CBCC_SET_PROFILE, &req, sizeof(req), NULL, 0, &ret, NULL)) {
		fprintf(stderr, "IOCTL_CBCC_SET_PROFILE rejected (err=%lu)\n",
			(unsigned long)GetLastError());
		return 1;
	}
	printf("OK: updated profile %s\n", g_profile_names[prof]);
	return 0;
}

static int cmd_simple(HANDLE h, DWORD ioctl, const char *name)
{
	DWORD ret = 0;
	if (!DeviceIoControl(h, ioctl, NULL, 0, NULL, 0, &ret, NULL)) {
		fprintf(stderr, "%s failed: err=%lu\n", name, (unsigned long)GetLastError());
		return 1;
	}
	printf("OK: %s\n", name);
	return 0;
}

static void fmt_ip(uint32_t fam, const uint8_t addr[16], char out[64])
{
	if (fam == 2) {
		snprintf(out, 64, "%u.%u.%u.%u", addr[0], addr[1], addr[2], addr[3]);
	} else {
		if (!inet_ntop(AF_INET6, addr, out, 64))
			snprintf(out, 64, "::");
	}
}

static int cmd_stats(HANDLE h)
{
	struct cbcc_win_stats st;
	memset(&st, 0, sizeof(st));
	DWORD ret = 0;
	if (!DeviceIoControl(h, IOCTL_CBCC_GET_STATS, NULL, 0, &st, sizeof(st), &ret, NULL)) {
		fprintf(stderr, "IOCTL_CBCC_GET_STATS failed: err=%lu\n",
			(unsigned long)GetLastError());
		return 1;
	}
	printf("flows: active=%u total=%u rules=%u sock_regs=%u peaks=%u inflight_inj=%d\n",
	       st.active_flows, st.total_flows, st.rule_count, st.sock_reg_count,
	       st.peak_count, st.inflight_injections);
	printf("tx: intercepted=%llu injected=%llu retrans=%llu bytes_buffered=%llu\n",
	       (unsigned long long)st.tx_packets_intercepted,
	       (unsigned long long)st.tx_packets_injected,
	       (unsigned long long)st.tx_retransmits,
	       (unsigned long long)st.bytes_buffered);
	printf("rx: intercepted=%llu acks_absorbed=%llu credit_acks=%llu bytes_acked=%llu\n",
	       (unsigned long long)st.rx_packets_intercepted,
	       (unsigned long long)st.rx_acks_absorbed,
	       (unsigned long long)st.credit_acks_injected,
	       (unsigned long long)st.bytes_acked);
	printf("misc: passthrough=%llu ecn_ce=%llu drop_errors=%llu\n",
	       (unsigned long long)st.passthrough_packets,
	       (unsigned long long)st.ecn_ce_events,
	       (unsigned long long)st.drop_errors);

	for (uint32_t i = 0; i < st.flow_snap_count; i++) {
		const struct cbcc_win_flow_info *f = &st.flows[i];
		char lip[64], rip[64];
		fmt_ip(f->family, f->local_addr, lip);
		fmt_ip(f->family, f->remote_addr, rip);
		const char *aname = (f->algo < CBCC_ALGO_COUNT) ? g_algo_names[f->algo] : "?";
		printf("  flow[%u] %s:%u -> %s:%u algo=%s st=%u mss=%u cwnd=%u flight=%u buf=%u "
		       "srtt=%uus min_rtt=%uus bw=%.2fMbps pacing=%.2fMbps deliv=%u lost=%u retx=%u "
		       "mode=%u wstate=0x%x warm=%llu\n",
		       i, lip, f->local_port, rip, f->remote_port, aname, f->state, f->mss,
		       f->cwnd, f->wire_inflight, f->buf_used, f->srtt_us, f->min_rtt_us,
		       (double)f->bw_bps * 8.0 / 1e6, (double)f->pacing_bps * 8.0 / 1e6,
		       f->delivered, f->lost, f->retrans, f->bbr_mode, f->wstate,
		       (unsigned long long)f->warm_target);
	}
	for (uint32_t i = 0; i < st.peak_snap_count; i++) {
		const struct cbcc_win_peak_info *p = &st.peaks[i];
		char ip[64];
		fmt_ip(p->family, p->addr, ip);
		printf("  peak[%u] ipv%u %s scope=%llu gen=%llu tx=%.2fMbps (%llu B/s) rx=%.2fMbps\n",
		       i, p->family == 2 ? 4 : 6, ip,
		       (unsigned long long)p->scope, (unsigned long long)p->generation,
		       (double)p->tx * 8.0 / 1e6, (unsigned long long)p->tx,
		       (double)p->rx * 8.0 / 1e6);
	}
	return 0;
}

static int cmd_add_rule(HANDLE h, int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "Usage: cbcc_ctl add-rule <algo> [--dst IP[/PREFIX]] [--dport PORT] [--sport PORT] [--rate BPS] [--brutal-rate BPS] [--brutal-gain TENTHS]\n");
		return 2;
	}
	int algo = parse_algo(argv[2]);
	if (algo < 0) {
		fprintf(stderr, "Unknown algo: %s\n", argv[2]);
		return 2;
	}
	struct cbcc_win_rule rule;
	memset(&rule, 0, sizeof(rule));
	rule.version = CBCC_WIN_ABI_VERSION;
	rule.algo = (uint32_t)algo;

	for (int i = 3; i < argc; i++) {
		if (strcmp(argv[i], "--dport") == 0 && i + 1 < argc) {
			rule.remote_port = (uint16_t)atoi(argv[++i]);
		} else if (strcmp(argv[i], "--sport") == 0 && i + 1 < argc) {
			rule.local_port = (uint16_t)atoi(argv[++i]);
		} else if (strcmp(argv[i], "--rate") == 0 && i + 1 < argc) {
			rule.max_pacing_rate = strtoull(argv[++i], NULL, 0);
		} else if (strcmp(argv[i], "--brutal-rate") == 0 && i + 1 < argc) {
			rule.opt.base.brutal_rate = strtoull(argv[++i], NULL, 0);
			rule.flags |= CBCC_RULE_F_HAS_OPT;
		} else if (strcmp(argv[i], "--brutal-gain") == 0 && i + 1 < argc) {
			rule.opt.base.brutal_gain = (uint32_t)strtoul(argv[++i], NULL, 0);
			rule.flags |= CBCC_RULE_F_HAS_OPT;
		} else if (strcmp(argv[i], "--dst") == 0 && i + 1 < argc) {
			char tmp[128];
			snprintf(tmp, sizeof(tmp), "%s", argv[++i]);
			char *sl = strchr(tmp, '/');
			int prefix = -1;
			if (sl) {
				*sl = '\0';
				prefix = atoi(sl + 1);
			}
			struct in_addr v4;
			struct in6_addr v6;
			if (inet_pton(AF_INET, tmp, &v4) == 1) {
				rule.family = CBCC_WIN_AF_INET;
				memcpy(rule.remote_addr, &v4, 4);
				rule.remote_prefix = (uint8_t)(prefix >= 0 ? prefix : 32);
			} else if (inet_pton(AF_INET6, tmp, &v6) == 1) {
				rule.family = CBCC_WIN_AF_INET6;
				memcpy(rule.remote_addr, &v6, 16);
				rule.remote_prefix = (uint8_t)(prefix >= 0 ? prefix : 128);
			} else {
				fprintf(stderr, "Invalid IP: %s\n", tmp);
				return 2;
			}
		} else {
			fprintf(stderr, "Unknown option: %s\n", argv[i]);
			return 2;
		}
	}

	DWORD ret = 0;
	if (!DeviceIoControl(h, IOCTL_CBCC_ADD_RULE, &rule, sizeof(rule),
			     &rule, sizeof(rule), &ret, NULL)) {
		fprintf(stderr, "IOCTL_CBCC_ADD_RULE failed: err=%lu\n",
			(unsigned long)GetLastError());
		return 1;
	}
	printf("OK: rule_id=%u algo=%s\n", rule.rule_id, g_algo_names[algo]);
	return 0;
}

static int cmd_del_rule(HANDLE h, int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "Usage: cbcc_ctl del-rule <rule_id>\n");
		return 2;
	}
	struct cbcc_win_del_rule_req req;
	req.rule_id = (uint32_t)strtoul(argv[2], NULL, 0);
	DWORD ret = 0;
	if (!DeviceIoControl(h, IOCTL_CBCC_DEL_RULE, &req, sizeof(req), NULL, 0, &ret, NULL)) {
		fprintf(stderr, "IOCTL_CBCC_DEL_RULE failed: err=%lu\n",
			(unsigned long)GetLastError());
		return 1;
	}
	printf("OK: deleted rule %u\n", req.rule_id);
	return 0;
}

static int cmd_test_invalid(HANDLE h)
{
	DWORD ret = 0;
	/* 1. Reject warm_default bit in per-socket override mask */
	struct cbcc_win_socket_req sreq;
	memset(&sreq, 0, sizeof(sreq));
	sreq.version = CBCC_WIN_ABI_VERSION;
	sreq.algo = CBCC_ALGO_BBR;
	sreq.family = CBCC_WIN_AF_INET;
	sreq.flags = CBCC_SOCK_F_HAS_OPT_V2;
	sreq.opt.bbr.profile = CBCC_PROFILE_STANDARD;
	sreq.opt.bbr.mask = CBCC_BIT(warm_default);
	sreq.opt.bbr.values.warm_default = 1;
	if (DeviceIoControl(h, IOCTL_CBCC_SET_SOCKET, &sreq, sizeof(sreq), NULL, 0, &ret, NULL)) {
		fprintf(stderr, "FAIL: driver accepted warm_default in override mask!\n");
		return 1;
	}
	/* 2. Reject out-of-range startup_pacing_gain (5000 > 4096) in override */
	sreq.opt.bbr.mask = CBCC_BIT(startup_pacing_gain);
	sreq.opt.bbr.values.startup_pacing_gain = 5000;
	if (DeviceIoControl(h, IOCTL_CBCC_SET_SOCKET, &sreq, sizeof(sreq), NULL, 0, &ret, NULL)) {
		fprintf(stderr, "FAIL: driver accepted out-of-range override!\n");
		return 1;
	}
	/* 3. Reject out-of-range brutal_rate */
	memset(&sreq, 0, sizeof(sreq));
	sreq.version = CBCC_WIN_ABI_VERSION;
	sreq.algo = CBCC_ALGO_BRUTAL;
	sreq.family = CBCC_WIN_AF_INET;
	sreq.opt.base.brutal_rate = 100; /* below BRUTAL_MIN_RATE */
	if (DeviceIoControl(h, IOCTL_CBCC_SET_SOCKET, &sreq, sizeof(sreq), NULL, 0, &ret, NULL)) {
		fprintf(stderr, "FAIL: driver accepted below-min brutal_rate!\n");
		return 1;
	}
	printf("OK: driver rejected all invalid overrides and bounds\n");
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
			"Usage: cbcc_ctl <show|set|reset|stats|forget|release|add-rule|del-rule|clear-rules|test-invalid>\n");
		return 2;
	}
	HANDLE h = open_drv();
	if (h == INVALID_HANDLE_VALUE)
		return 1;

	int rc = 2;
	if (strcmp(argv[1], "show") == 0)
		rc = cmd_show(h);
	else if (strcmp(argv[1], "set") == 0)
		rc = cmd_set(h, argc, argv);
	else if (strcmp(argv[1], "reset") == 0)
		rc = cmd_simple(h, IOCTL_CBCC_RESET_PROFILES, "reset");
	else if (strcmp(argv[1], "stats") == 0)
		rc = cmd_stats(h);
	else if (strcmp(argv[1], "forget") == 0)
		rc = cmd_simple(h, IOCTL_CBCC_FORGET_HISTORY, "forget");
	else if (strcmp(argv[1], "release") == 0)
		rc = cmd_simple(h, IOCTL_CBCC_RELEASE_FLOWS, "release");
	else if (strcmp(argv[1], "clear-rules") == 0)
		rc = cmd_simple(h, IOCTL_CBCC_CLEAR_RULES, "clear-rules");
	else if (strcmp(argv[1], "add-rule") == 0)
		rc = cmd_add_rule(h, argc, argv);
	else if (strcmp(argv[1], "del-rule") == 0)
		rc = cmd_del_rule(h, argc, argv);
	else if (strcmp(argv[1], "test-invalid") == 0)
		rc = cmd_test_invalid(h);
	else
		fprintf(stderr, "Unknown command: %s\n", argv[1]);

	CloseHandle(h);
	return rc;
}
