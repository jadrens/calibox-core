/* SPDX-License-Identifier: GPL-2.0-or-later */
/* BPF map and helper shims for unmodified cc.bpf.c on Windows LLP64. */
#ifndef CBCC_WIN_SHIM_BPF_HELPERS_H
#define CBCC_WIN_SHIM_BPF_HELPERS_H

#define SEC(name)
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define LIBBPF_PIN_BY_NAME 1

#ifndef CBCC_CUSTOM_BPF_HELPERS
static void *cbcc_win_storage_get(const void *map, struct sock *sk, u64 flags);
static void *cbcc_win_peak_lookup(const void *key);
static void cbcc_win_peak_insert(const void *key);
static u32 cbcc_win_prandom_u32(void);

#define bpf_sk_storage_get(map, sk, value, flags) \
	((void)(value), cbcc_win_storage_get((map), (sk), (flags)))
#define bpf_map_lookup_elem(map, key) ((void)(map), cbcc_win_peak_lookup((key)))
#define bpf_map_update_elem(map, key, value, flags) \
	((void)(map), (void)(value), (void)(flags), cbcc_win_peak_insert((key)))
#define bpf_get_prandom_u32() cbcc_win_prandom_u32()
#endif

#endif /* CBCC_WIN_SHIM_BPF_HELPERS_H */
