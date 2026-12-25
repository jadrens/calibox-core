/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Plain C function signatures for struct_ops programs in cc.bpf.c. */
#ifndef CBCC_WIN_SHIM_BPF_TRACING_H
#define CBCC_WIN_SHIM_BPF_TRACING_H

#define BPF_PROG(name, args...) name(args)

#endif /* CBCC_WIN_SHIM_BPF_TRACING_H */
