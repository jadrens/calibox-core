/* SPDX-License-Identifier: GPL-2.0 */
/* The BPF helpers cc.bpf.c uses, implemented in cbcc_module.c. */
#ifndef CBCC_SHIM_BPF_HELPERS_H
#define CBCC_SHIM_BPF_HELPERS_H
#define SEC(name)
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name
#define LIBBPF_PIN_BY_NAME 1

static void *cbcc_storage_get(const void *map, struct sock *sk, u64 flags);
static void *cbcc_peak_lookup(const void *key);
static void cbcc_peak_insert(const void *key);

#define bpf_sk_storage_get(map, sk, value, flags) cbcc_storage_get(map, sk, flags)
#define bpf_map_lookup_elem(map, key) cbcc_peak_lookup(key)
#define bpf_map_update_elem(map, key, value, flags) ((void)(value), cbcc_peak_insert(key))
#define bpf_get_prandom_u32() prandom_u32()
#endif
