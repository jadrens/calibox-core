// SPDX-License-Identifier: GPL-2.0
/*
 * Upstream TCP BBR as a loadable module for Android GKI kernels that ship
 * without CONFIG_TCP_CONG_BBR. The algorithm is compiled unmodified from the
 * kernel tree the module is built against.
 *
 * GKI trims minmax_running_max() from its exports, so a private copy of
 * lib/win_minmax.c is used instead.
 */
#include <linux/module.h>
#include <linux/win_minmax.h>

static u32 cb_minmax_subwin_update(struct minmax *m, u32 win,
				   const struct minmax_sample *val)
{
	u32 dt = val->t - m->s[0].t;

	if (unlikely(dt > win)) {
		/* The best sample expired: promote the 2nd and 3rd choices. */
		m->s[0] = m->s[1];
		m->s[1] = m->s[2];
		m->s[2] = *val;
		if (unlikely(val->t - m->s[0].t > win)) {
			m->s[0] = m->s[1];
			m->s[1] = m->s[2];
			m->s[2] = *val;
		}
	} else if (unlikely(m->s[1].t == m->s[0].t) && dt > win / 4) {
		m->s[2] = m->s[1] = *val;
	} else if (unlikely(m->s[2].t == m->s[1].t) && dt > win / 2) {
		m->s[2] = *val;
	}
	return m->s[0].v;
}

static u32 cb_minmax_running_max(struct minmax *m, u32 win, u32 t, u32 meas)
{
	struct minmax_sample val = { .t = t, .v = meas };

	if (unlikely(val.v >= m->s[0].v) || unlikely(val.t - m->s[2].t > win))
		return minmax_reset(m, t, meas);

	if (unlikely(val.v >= m->s[1].v))
		m->s[2] = m->s[1] = val;
	else if (unlikely(val.v >= m->s[2].v))
		m->s[2] = val;

	return cb_minmax_subwin_update(m, win, &val);
}

#define minmax_running_max cb_minmax_running_max
#include <net/ipv4/tcp_bbr.c>
