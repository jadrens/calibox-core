#!/bin/sh
# Regenerate every result file of the report (real ADTP stack, virtual time, 30 seeds each).
# usage: docs/adtp_lab_results/run_all.sh   (from the repository root, after
#        cargo +1.96 build --release -p calibox-adtp --example adtp_lab)
set -e
LAB=./target/release/examples/adtp_lab
OUT=docs/adtp_lab_results
SEEDS=${SEEDS:-30}
# `legacy` runs the pre-change decision rule; it reproduces the pre-change build bit for bit.
$LAB --seeds $SEEDS --variant legacy --json $OUT/baseline/default.json > $OUT/baseline/default.md
for v in default legacy+exo analytic-noexo delay-model online neural fec-off fec-dial-50 fec-dial+50 fec-fixed20 retx-bbr3 retx-auto; do
    $LAB --seeds $SEEDS --variant $v --json $OUT/new/$v.json > $OUT/new/$v.md
done
for v in default legacy+exo analytic-noexo delay-model online neural fec-off; do
    python3 $OUT/compare.py $OUT/baseline/default.json $OUT/new/$v.json > $OUT/new/$v.vs-baseline.md
done
