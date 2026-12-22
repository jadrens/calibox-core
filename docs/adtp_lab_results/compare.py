#!/usr/bin/env python3
"""Compare two adtp_lab --json result files using paired per-seed 95% CIs.

usage: compare.py BASE.json NEW.json [--all]
Reports:
  - Material regressions (95% CI strictly worse AND exceeds practical floor)
  - Minor significant regressions (95% CI strictly worse, below practical floor)
  - Material improvements (95% CI strictly better AND exceeds practical floor)
  - Separate summaries for bulk % of bound, shared-bottleneck queue/Jain, and non-bulk p99/overhead.
"""
import json
import math
import sys


def load(path):
    with open(path) as f:
        return {sc["scenario"]: sc for sc in json.load(f)}


def paired_ci(diffs):
    diffs = [d for d in diffs if d is not None and math.isfinite(d)]
    n = len(diffs)
    if n == 0:
        return 0.0, 0.0, True
    m = sum(diffs) / n
    if n == 1:
        return m, 0.0, True
    var = sum((d - m) ** 2 for d in diffs) / (n - 1)
    if var <= 1e-18:
        return m, 0.0, True
    se = math.sqrt(var / n)
    return m, 1.96 * se, False


def paired_diffs(xs, ys):
    return [a - b for a, b in zip(xs, ys) if a is not None and b is not None and math.isfinite(a) and math.isfinite(b)]


def mean(xs):
    xs = [x for x in xs if x is not None and math.isfinite(x)]
    return sum(xs) / len(xs) if xs else float("nan")


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    show_all = "--all" in sys.argv[1:]
    if len(args) < 2:
        print("usage: compare.py BASE.json NEW.json [--all]", file=sys.stderr)
        sys.exit(2)
    base, new = load(args[0]), load(args[1])

    mat_reg, min_reg, mat_imp = [], [], []
    bulk_pct_b, bulk_pct_n = [], []
    nb_p99_b, nb_p99_n = [], []
    nb_ov_b, nb_ov_n = [], []
    sh_q_b, sh_q_n, sh_qd_b, sh_qd_n, sh_j_b, sh_j_n = [], [], [], [], [], []
    total = 0

    rows = []
    for name, bsc in base.items():
        nsc = new.get(name)
        if nsc is None:
            continue
        total += 1
        bs, ns = bsc["seeds"], nsc["seeds"]
        n = min(len(bs), len(ns))
        bs, ns = bs[:n], ns[:n]
        is_bulk = bsc.get("is_bulk_dominant", False)
        nw = len(bs[0]["workloads"])
        is_shared = bsc.get("conns", 1) > 1 or bsc.get("group") == "v2-shared"
        b_bound = bsc["bound_goodput_mbps"]

        bdone = sum(1 for s in bs if s["complete"])
        ndone = sum(1 for s in ns if s["complete"])

        bg = [s["goodput_mbps"] for s in bs]
        ng = [s["goodput_mbps"] for s in ns]
        bg_m, ng_m = mean(bg), mean(ng)
        dg_m, dg_ci, dg_det = paired_ci(paired_diffs(ng, bg))
        dg_pct = (dg_m / max(bg_m, 1e-9)) * 100.0

        bo = [s["overhead"] for s in bs]
        no = [s["overhead"] for s in ns]
        bo_m, no_m = mean(bo), mean(no)
        do_m, do_ci, _ = paired_ci(paired_diffs(no, bo))

        bst = [s["stall_ms"] for s in bs]
        nst = [s["stall_ms"] for s in ns]
        bst_m, nst_m = mean(bst), mean(nst)
        dst_m, dst_ci, _ = paired_ci(paired_diffs(nst, bst))

        bqd = [s.get("queue_drops", 0) for s in bs]
        nqd = [s.get("queue_drops", 0) for s in ns]
        bqd_m, nqd_m = mean(bqd), mean(nqd)
        dqd_m, dqd_ci, _ = paired_ci(paired_diffs(nqd, bqd))

        bq = [s.get("q_mean_ms", 0.0) for s in bs]
        nq = [s.get("q_mean_ms", 0.0) for s in ns]
        bq_m, nq_m = mean(bq), mean(nq)
        dq_m, dq_ci, _ = paired_ci(paired_diffs(nq, bq))

        if is_bulk and not is_shared:
            bpb = mean([100.0 * s["goodput_mbps"] / max(s.get("bound_goodput_mbps", b_bound), 1e-9) for s in bs])
            bpn = mean([100.0 * s["goodput_mbps"] / max(s.get("bound_goodput_mbps", b_bound), 1e-9) for s in ns])
            bulk_pct_b.append(bpb)
            bulk_pct_n.append(bpn)
        if not is_bulk:
            nb_p99_b.append(mean([s["workloads"][0]["p99_ms"] for s in bs]))
            nb_p99_n.append(mean([s["workloads"][0]["p99_ms"] for s in ns]))
            nb_ov_b.append(bo_m)
            nb_ov_n.append(no_m)
        if is_shared:
            sh_q_b.append(bq_m)
            sh_q_n.append(nq_m)
            sh_qd_b.append(bqd_m)
            sh_qd_n.append(nqd_m)
            bj = [s["jain"] for s in bs if s.get("jain") is not None]
            nj = [s["jain"] for s in ns if s.get("jain") is not None]
            if bj and nj:
                sh_j_b.append(mean(bj))
                sh_j_n.append(mean(nj))

        flags = []
        minor = []
        imps = []

        if ndone < bdone:
            flags.append(f"INCOMPLETE({bdone}->{ndone})")
        elif ndone > bdone:
            imps.append(f"complete+({bdone}->{ndone})")

        def check_higher_better(tag, m, ci, base_val, floor_abs, floor_rel=0.0):
            floor = max(floor_abs, abs(base_val) * floor_rel)
            if m + ci < -1e-9:
                if abs(m) > floor:
                    flags.append(f"{tag}-")
                else:
                    minor.append(f"{tag}-")
            elif m - ci > 1e-9 and abs(m) > floor:
                imps.append(f"{tag}+")

        def check_lower_better(tag, m, ci, base_val, floor_abs, floor_rel=0.0):
            floor = max(floor_abs, abs(base_val) * floor_rel)
            if m - ci > 1e-9:
                if abs(m) > floor:
                    flags.append(f"{tag}-")
                else:
                    minor.append(f"{tag}-")
            elif m + ci < -1e-9 and abs(m) > floor:
                imps.append(f"{tag}+")

        # Goodput (meaningful for bulk/mixed/shared; app-limited flows are rate-fixed).
        if is_bulk or is_shared or nw > 1:
            check_higher_better("gp", dg_m, dg_ci, bg_m, 0.01, 0.015)

        # Delay p99/p999 on non-bulk workloads only (avoid double-counting bulk transfer time).
        p99_str = "-"
        if not is_bulk or nw > 1:
            bp0 = [s["workloads"][0]["p99_ms"] for s in bs]
            np0 = [s["workloads"][0]["p99_ms"] for s in ns]
            bp0_m, np0_m = mean(bp0), mean(np0)
            dp0_m, dp0_ci, _ = paired_ci(paired_diffs(np0, bp0))
            check_lower_better("p99", dp0_m, dp0_ci, bp0_m, 2.0, 0.03)
            bp999 = [s["workloads"][0]["p999_ms"] for s in bs]
            np999 = [s["workloads"][0]["p999_ms"] for s in ns]
            dp999_m, dp999_ci, _ = paired_ci(paired_diffs(np999, bp999))
            check_lower_better("p999", dp999_m, dp999_ci, mean(bp999), 3.0, 0.04)
            p99_str = f"{bp0_m:.0f}->{np0_m:.0f}"

        check_lower_better("ov", do_m, do_ci, bo_m, 0.015, 0.0)
        check_lower_better("stall", dst_m, dst_ci, bst_m, 15.0, 0.15)
        check_lower_better("qdrop", dqd_m, dqd_ci, bqd_m, 15.0, 0.20)
        if is_shared or bq_m > 5.0 or nq_m > 5.0:
            check_lower_better("qms", dq_m, dq_ci, bq_m, 5.0, 0.15)

        jain_str = "-"
        if is_shared:
            bj = [s["jain"] for s in bs if s.get("jain") is not None]
            nj = [s["jain"] for s in ns if s.get("jain") is not None]
            if len(bj) == len(nj) and bj:
                dj_m, dj_ci, _ = paired_ci(paired_diffs(nj, bj))
                check_higher_better("jain", dj_m, dj_ci, mean(bj), 0.03, 0.0)
                jain_str = f"{mean(bj):.3f}->{mean(nj):.3f}"

        if flags:
            mat_reg.append((name, flags))
        if minor:
            min_reg.append((name, minor))
        if imps:
            mat_imp.append((name, imps))

        if show_all or flags or imps or minor:
            det = "d" if dg_det else ""
            rows.append(
                f"| {name} | {bg_m:.2f}->{ng_m:.2f} ({dg_pct:+.1f}%{det}) | "
                f"{p99_str} | {bo_m:.3f}->{no_m:.3f} | {bst_m:.0f}->{nst_m:.0f} | "
                f"{bqd_m:.0f}->{nqd_m:.0f} | {bq_m:.1f}->{nq_m:.1f} | {jain_str} | "
                f"{' '.join(flags + imps)} {('[' + ' '.join(minor) + ']') if minor else ''} |"
            )

    print("| scenario | goodput b->n (Δ%) | nb p99 ms | overhead | stall ms | qdrop | qmean ms | jain | flags |")
    print("|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        print(r)

    print("\n### Summary")
    print(f"- Scenarios compared: {total}")
    print(f"- Material regressions (95% CI + floor): {len(mat_reg)}")
    for name, fs in mat_reg:
        print(f"  - REG {name}: {' '.join(fs)}")
    print(f"- Minor significant regressions (95% CI only): {len(min_reg)}")
    print(f"- Material improvements (95% CI + floor): {len(mat_imp)}")
    if bulk_pct_b:
        print(f"- Bulk single-conn mean % of bound: {mean(bulk_pct_b):.1f}% -> {mean(bulk_pct_n):.1f}%")
    if nb_p99_b:
        print(f"- Non-bulk mean p99 / overhead: {mean(nb_p99_b):.1f} ms / {mean(nb_ov_b):.3f} -> {mean(nb_p99_n):.1f} ms / {mean(nb_ov_n):.3f}")
    if sh_q_b:
        print(f"- Shared-bottleneck mean q_mean / qdrop / Jain: {mean(sh_q_b):.1f} ms / {mean(sh_qd_b):.0f} / {mean(sh_j_b):.3f} -> {mean(sh_q_n):.1f} ms / {mean(sh_qd_n):.0f} / {mean(sh_j_n):.3f}")


if __name__ == "__main__":
    main()
