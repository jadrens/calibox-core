"""Generate paired training outcomes using real, isolated TUN flows."""
import argparse
import concurrent.futures
import itertools
import json
import os
from pathlib import Path
import random
import subprocess
import sys

LINK = Path(__file__).resolve().parents[1] / "adtp_retx_link.py"


def collect(case):
    seed, (rate, rtt, loss) = case
    rng = random.Random(seed)
    queue = rng.choice([48, 96, 192, 384])
    mib = rng.choice([2, 4, 6]) if rate >= 48 else 1
    actions = ["base", "fast", "careful"]
    rng.shuffle(actions)
    row = dict(rate=rate, rtt=rtt, loss=loss, queue=queue, mib=mib, seed=seed)
    for action in actions:
        run = subprocess.run([
            "unshare", "-Urn", sys.executable, str(LINK), args.binary,
            "--no-tcp", "--ml-startup", "--rounds", "1", "--seed", str(seed),
            "--rate", str(rate), "--queue-kib", str(queue), "--cases", f"{rtt},{loss},{mib}",
        ], env=dict(os.environ, ADTP_LAB_PROFILE=action), check=True,
            capture_output=True, text=True, timeout=60)
        data = run.stdout.split()
        if "profile=" not in run.stdout:
            raise RuntimeError("expected an ML-capable adtp_vs_tcp_stress binary")
        features = next((json.loads(s[6:]) for s in run.stderr.splitlines() if s.startswith("TRAIN ")), None)
        row[action] = dict(x=features, speed=float(data[6]), wire=int(data[7]), drops=int(data[8]))
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--workers", type=int, default=5)
    args = parser.parse_args()
    cases = list(itertools.product([12, 24, 36, 48, 72, 96, 128, 160, 224],
                                   [15, 25, 35, 55, 75, 95, 125, 175, 220], [0, .01]))
    random.Random(42).shuffle(cases)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        observed = 0
        for i, row in enumerate(pool.map(collect, enumerate(cases, 100)), 1):
            observed += int(any(row[a]["x"] for a in ("base", "fast", "careful")))
            if i == 6 and not observed:
                raise RuntimeError("no training features; check --features retx-ml-lab")
            print(json.dumps(row, separators=(",", ":")), flush=True)
