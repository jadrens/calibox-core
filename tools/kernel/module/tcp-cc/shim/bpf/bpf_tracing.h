/* SPDX-License-Identifier: GPL-2.0 */
/* struct_ops programs become plain functions with the kernel's own signature,
 * which is also what CFI checks on the indirect call. */
#define BPF_PROG(name, args...) name(args)
