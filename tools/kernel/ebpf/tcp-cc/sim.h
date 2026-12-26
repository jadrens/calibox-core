/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Closed loop around the real model: one flow, one bottleneck, 100 us steps.
 * Emulates the parts of tcp_input.c / tcp_output.c each kernel interface relies
 * on, including PRR and tcp_update_pacing_rate() for the 5.15 object. */
int printf(const char *fmt, ...);
int fflush(void *f);
void *memset(void *s, int c, unsigned long n);

struct sim_pkt { u32 sent_us, prior_delivered; u64 prior_mstamp, first_tx; bool ce, lost, app_limited; };
struct sim_cfg {
	const char *name;
	u32 rate;      /* packets per ms */
	u32 rtt_us, buffer; /* packets */
	u32 mark_at;   /* CE above this queue, 0 = no ECN */
	u32 loss_ppm;
	bool accecn;
	u32 profile;
	u32 on_ms, off_ms; /* bursts with pauses, 0 = unlimited data */
	u32 ms;            /* length, 0 = SIM_MS */
};
struct sim_result { double util, queue, startup_bw, probe_rtt; u32 lost, marked, max_min_rtt; };

#define SIM_N (1U << 20)
#define SIM_US 100
#define SIM_MS 12000

static struct sim_result simulate(const struct sim_cfg *c)
{
	static struct sim_pkt q[SIM_N], wire[SIM_N];
	static u64 due[SIM_N]; /* ACK arrival of wire[] */
	static union { struct tcp_sock tp; char pad[sizeof(struct tcp_sock) + 64]; } mem;
	struct tcp_sock *tp = &mem.tp;
	struct sock *sk = (struct sock *)tp;
	struct inet_connection_sock *icsk = (void *)tp;
	const struct cbcc_profile *p = &cbcc_profiles[c->profile];
	struct sim_result r = {};
	u32 qh = 0, qt = 0, wh = 0, wt = 0, ece_until = 0, cwr_end = 0, seed = 1;
	double credit = 0, tokens = 0, qsum = 0;
	u64 done = 0, samples = 0, first_tx = 0, busy = 0, probing = 0;
	u32 ms = c->ms ? c->ms : SIM_MS;

	memset(&mem, 0, sizeof(mem));
	memset(ext_mem, 0, sizeof(ext_mem));
	memset(&storage, 0, sizeof(storage));
	memset(&tuning, 0, sizeof(tuning));
	memset(&peak, 0, sizeof(peak));
	storage.flags = CBCC_F_HAS_OPT; /* cold start */
	tp->mss_cache = 1448;
	tp->snd_cwnd = 10;
	tp->snd_cwnd_clamp = ~0U;
	tp->rtt_min.s[0].v = ~0U;
	tp->tcp_mstamp = 1000000;
	tp->is_cwnd_limited = 1;
	sk->sk_max_pacing_rate = sk->sk_pacing_rate = ~0UL;
	sk->sk_pacing_shift = 10;
	if (c->mark_at)
		tp->ecn_flags = TCP_ECN_OK | (c->accecn ? TCP_ECN_ACCECN : 0);
	bbr_init(sk, c->profile);

	for (u32 t = 0; t < ms * 1000 / SIM_US; t++) {
		u64 now = tp->tcp_mstamp += SIM_US;
		tp->tcp_clock_cache = now * 1000;
		/* Bottleneck. */
		tokens += (double)c->rate * SIM_US / 1000;
		while (tokens >= 1 && qh != qt) {
			wire[wt % SIM_N] = q[qh++ % SIM_N];
			due[wt++ % SIM_N] = now + c->rtt_us;
			tokens -= 1;
		}
		if (qh == qt && tokens > 1)
			tokens = 1;
		/* One ACK for everything that arrived in this step. */
		u32 acked = 0, lost = 0, marks = 0;
		struct sim_pkt last = {};
		while (wh != wt && due[wh % SIM_N] <= now) {
			struct sim_pkt *k = &wire[wh++ % SIM_N];
			if (k->lost) {
				lost++;
				continue;
			}
			acked++;
			marks += k->ce;
			last = *k;
		}
		if (acked || lost) {
#ifdef CBCC_NO_CC
			bbr_compat(sk, p); /* in_ack_event: what the last ACK left behind */
#endif
			u32 rtt = now - last.sent_us, prior_inflight = tp->packets_out;
			bool ece = false;
			if (marks && (s32)(now - ece_until) >= 0)
				ece_until = now + rtt; /* until CWR reaches the receiver */
			if (!c->accecn)
				ece = marks || (s32)(now - ece_until) < 0;
			r.marked += marks;
			r.lost += lost;
			tp->packets_out -= acked + lost;
			tp->delivered += acked;
			tp->lost += lost;
			if (tp->app_limited && after(tp->delivered, tp->app_limited))
				tp->app_limited = 0;
			tp->delivered_ce += c->accecn ? marks : ece && c->mark_at ? acked : 0;
			if (acked) {
				tp->srtt_us = tp->srtt_us ? tp->srtt_us - (tp->srtt_us >> 3) + rtt : rtt << 3;
				tp->delivered_mstamp = now;
				first_tx = last.sent_us;
			}
			/* Recovery on loss, CWR on ECE, for one round. */
			u8 want = lost ? TCP_CA_Recovery : ece ? TCP_CA_CWR : TCP_CA_Open;
			if (want > icsk->icsk_ca_state) {
				if (icsk->icsk_ca_state == TCP_CA_Open) {
					tp->prior_cwnd = tp->snd_cwnd;
					tp->prr_delivered = tp->prr_out = 0;
					save_cwnd(sk, ca_priv(sk));
#ifdef CBCC_NO_CC
					tp->snd_ssthresh = tp->snd_cwnd;
#endif
					cwr_end = tp->delivered + tp->packets_out;
				}
				icsk->icsk_ca_state = want;
			} else if (icsk->icsk_ca_state && !lost && (s32)(tp->delivered - cwr_end) >= 0) {
#ifdef CBCC_NO_CC
				if (tp->snd_ssthresh < TCP_INFINITE_SSTHRESH)
					tp->snd_cwnd = tp->snd_ssthresh;
#endif
				icsk->icsk_ca_state = TCP_CA_Open;
			}
			struct rate_sample rs = { .delivered = -1, .interval_us = -1, .rtt_us = -1 };
			rs.acked_sacked = acked;
			rs.losses = lost;
			rs.prior_in_flight = prior_inflight;
			if (acked) {
				u64 snd = last.sent_us - last.first_tx, ack = now - last.prior_mstamp;
				rs.prior_delivered = last.prior_delivered;
				rs.delivered = tp->delivered - last.prior_delivered;
				rs.interval_us = max_u64(snd, ack);
				rs.rtt_us = rtt;
				rs.is_app_limited = last.app_limited;
			}
#ifdef CBCC_NO_CC
			struct cbcc_ext *e = (void *)ext_mem;
			if (acked) {
				e->rtt_us = rtt;
				tp->rate_delivered = rs.delivered;
				tp->rate_interval_us = rs.interval_us;
			}
			if (icsk->icsk_ca_state >= TCP_CA_CWR) { /* PRR, no cong_avoid */
				s32 delta = tp->snd_ssthresh - tp->packets_out, snd;
				tp->prr_delivered += acked;
				if (delta < 0)
					snd = (u64)tp->snd_ssthresh * tp->prr_delivered / tp->prior_cwnd -
					      tp->prr_out;
				else
					snd = delta < (s32)acked + 1 ? delta : (s32)acked + 1;
				tp->snd_cwnd = tp->packets_out + (snd > 1 ? snd : 1);
			} else {
				bbr_compat(sk, p);
			}
			u64 rate = (u64)tp->mss_cache * 8000000 *
				   (tp->snd_cwnd < tp->snd_ssthresh / 2 ? 2 : 1.2) *
				   max_u32(tp->snd_cwnd, tp->packets_out) / max_u32(tp->srtt_us, 1);
			sk->sk_pacing_rate = min_u64(rate, sk->sk_max_pacing_rate);
#else
			bbr_main(sk, &rs, p);
#endif
		}
#ifdef CBCC_NO_CC
		restore_cwnd(sk); /* min_tso_segs */
#endif
		/* Paced sender. */
		bool data = !c->on_ms || t * SIM_US / 1000 % (c->on_ms + c->off_ms) < c->on_ms;
		if (data && !tp->packets_out) { /* tcp_event_data_sent() */
			first_tx = tp->delivered_mstamp = now;
			bbr_tx_start(sk, p);
		} else if (!data && !tp->app_limited) {
			tp->app_limited = max_u32(tp->delivered + tp->packets_out, 1);
		}
		credit += (double)min_u64(sk->sk_pacing_rate, 1ULL << 40) * SIM_US / 1e6 / tp->mss_cache;
		if (credit > 64)
			credit = 64;
		while (data && credit >= 1 && tp->packets_out < tp->snd_cwnd) {
			struct sim_pkt k = {
				.sent_us = now, .prior_delivered = tp->delivered,
				.prior_mstamp = tp->delivered_mstamp ? tp->delivered_mstamp : now,
				.first_tx = first_tx ? first_tx : now,
				.app_limited = tp->app_limited,
			};
			seed = seed * 1664525 + 1013904223;
			k.lost = qt - qh >= c->buffer || (seed >> 8) % 1000000 < c->loss_ppm;
			k.ce = c->mark_at && qt - qh >= c->mark_at;
			if (k.lost) { /* dropped at the queue, noticed one RTT later */
				wire[wt % SIM_N] = k;
				due[wt++ % SIM_N] = now + c->rtt_us;
			} else {
				q[qt++ % SIM_N] = k;
			}
			tp->packets_out++;
			tp->prr_out++;
			credit -= 1;
		}
		if (!r.startup_bw && full_bw_reached(ca_priv(sk))) /* share of the link found */
			r.startup_bw = max_bw(ca_priv(sk)) * 1000.0 / BW_UNIT / c->rate;
		if (t >= 2000000 / SIM_US) { /* steady state, after 2 s */
			done += acked;
			qsum += qt - qh;
			samples++;
			struct cbbr *b = ca_priv(sk);
			busy += data;
			probing += data && b->mode == BBR_PROBE_RTT;
			r.max_min_rtt = max_u32(r.max_min_rtt, b->min_rtt_us);
		}
	}
	r.util = (double)done / ((double)c->rate * (ms - 2000));
	r.probe_rtt = (double)probing / busy;
	r.queue = qsum / samples;
	printf("  %-22s startup %3.0f%%  util %5.1f%%  queue %6.1f pkts  lost %5u  marked %6u  min_rtt <= %u  probe_rtt %4.1f%%\n",
	       c->name, r.startup_bw * 100, r.util * 100, r.queue, r.lost, r.marked, r.max_min_rtt, r.probe_rtt * 100);
	fflush(0);
	return r;
}

static void run_sims(void)
{
	/* 100 packets/ms is about 1.2 Gbit/s, 10 about 120 Mbit/s. */
	struct sim_cfg clean = { "clean 40ms", 10, 40000, 4000 };
	struct sim_cfg shallow = { "shallow buffer 40ms", 10, 40000, 60 };
	struct sim_cfg lossy = { "0.5% loss 40ms", 10, 40000, 4000, 0, 5000 };
	struct sim_cfg ecn = { "classic ECN 40ms", 10, 40000, 4000, 40 };
	struct sim_cfg acc = { "AccECN 1ms", 100, 1000, 4000, 30, 0, true };
	struct sim_cfg noecn = { "same without ECN 1ms", 100, 1000, 4000 };

	assert(simulate(&clean).util > 0.90);
	struct sim_cfg cold = { "  conservative", 10, 20000, 4000, .profile = CBCC_PROFILE_CONSERVATIVE };
	assert(simulate(&cold).startup_bw > 0.90);
	assert(simulate(&shallow).util > 0.70);
	assert(simulate(&lossy).util > 0.70);
	struct sim_cfg heavy = { "25% loss 60ms", 3, 60000, 1000, 0, 250000,
				 .profile = CBCC_PROFILE_AGGRESSIVE };
	struct sim_result recovery = simulate(&heavy);
	assert(recovery.util > 0.30 && recovery.queue < 20 && recovery.lost);
	struct sim_result a = simulate(&ecn);
	assert(a.util > 0.80 && a.marked && !a.lost);
	struct sim_cfg longer = { "clean 40ms, 60 s", 10, 40000, 4000, .ms = 60000 };
	struct sim_cfg bursts = { "1 s bursts every 7 s", 10, 40000, 4000, .on_ms = 1000, .off_ms = 6000, .ms = 60000 };
	/* The minimum RTT must not expire into a sample with a queue. */
	assert(simulate(&longer).max_min_rtt < 40400);
	/* A pause drains the path, so a burst must not begin with ProbeRTT. */
	assert(simulate(&bursts).probe_rtt < 0.01);
	const char *names[] = { 0, "  conservative", "  aggressive", "  insane" };
	for (u32 i = 1; i < CBCC_PROFILES; i++) {
		ecn.name = names[i];
		ecn.profile = i;
		a = simulate(&ecn);
		assert(a.util > 0.70 && a.marked && !a.lost);
		/* Miscounted rounds on 5.15 used to end Startup at 43%. */
		assert(i != CBCC_PROFILE_CONSERVATIVE || a.startup_bw > 0.50);
	}
	struct sim_result x = simulate(&acc), y = simulate(&noecn);
	assert(x.util > 0.80 && x.marked && x.queue <= y.queue);
	assert(y.max_min_rtt < 1300);
}
