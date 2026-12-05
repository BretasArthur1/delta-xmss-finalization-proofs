#!/usr/bin/env python3
"""Counting simulator for authentication-path delta encodings.

Counts the path nodes each strategy puts on the wire. No signatures are
produced: path bytes depend only on leaf indices and on which messages
arrive. A self-test on a real hash tree checks the decoding rule first.

Run:  python3 experiments/sim.py
Writes experiments/results/preliminary.csv and prints Markdown tables.
"""
import csv
import hashlib
import os
import random

# ---------------------------------------------------------------- core rule


def d(a: int, b: int) -> int:
    """Number of lowest levels on which the paths of leaves a and b differ."""
    return (a ^ b).bit_length()


# ---------------------------------------------------------------- self-test


def _tree(h):
    lv = [[hashlib.sha256(b"leaf%d" % i).digest() for i in range(1 << h)]]
    for _ in range(h):
        p = lv[-1]
        lv.append([hashlib.sha256(p[i] + p[i + 1]).digest() for i in range(0, len(p), 2)])
    return lv


def _verify(lv, h, idx, path):
    node = lv[0][idx]
    anc = [node]
    for j in range(h):
        node = hashlib.sha256(path[j] + node if (idx >> j) & 1 else node + path[j]).digest()
        anc.append(node)
    return node == lv[h][0], anc


def selftest(h=6):
    """Rebuild every path from every cached one and check it reaches the root.

    The delta is encoded against `base`; the receiver holds `held`, any index
    between base and b. It must decode with only levels 0..d(base,b)-2 sent.
    """
    lv = _tree(h)
    full = lambda i: [lv[j][(i >> j) ^ 1] for j in range(h)]
    n = 1 << h
    for b in range(1, n):
        for base in range(b):
            sent = full(b)[: max(d(base, b) - 1, 0)]
            for held in range(base, b):
                ok, anc = _verify(lv, h, held, full(held))
                assert ok
                k = d(held, b)
                assert k - 1 <= len(sent)
                path = sent[: k - 1] + [anc[k - 1]] + full(held)[k:]
                assert _verify(lv, h, b, path)[0], (base, held, b)
    return n


# ---------------------------------------------------------------- simulation

STRATEGIES = [
    ("full", "Full path", None),
    ("dxmss", "Delta-XMSS, full path on desync", None),
    ("ours", "Ours, receiver states its base", None),
    ("ours_k", "Ours, base 2 back, no feedback", 2),
    ("ours_k", "Ours, base 4 back, no feedback", 4),
    ("ours_k", "Ours, base 8 back, no feedback", 8),
]


def run(h, indices, p, kind, k, rng):
    """Return (nodes per message sent, number of full-path recoveries)."""
    costs, recov = [], 0
    held = indices[0]  # first message: full path, always delivered
    costs.append(h)
    for i in range(1, len(indices)):
        b, prev = indices[i], indices[i - 1]
        lost = rng.random() < p
        if kind == "full":
            c = h
        elif kind == "dxmss":
            c = d(prev, b)  # the changed nodes; nu(idx)+1 for consecutive indices
            if not lost and held != prev:
                c += h
                recov += 1
        elif kind == "ours":
            c = d(held, b) - 1
        else:  # ours_k
            base = indices[max(0, i - k)]
            c = d(base, b) - 1
            if not lost and held < base:
                c += h
                recov += 1
        if not lost:
            held = b
        costs.append(c)
    return costs, recov


def pct(xs, q):
    s = sorted(xs)
    return s[min(len(s) - 1, int(q * len(s)))]


SCENARIOS = [
    # name, tree height, node bytes, leaf indices signed in order, trials
    ("XMSS-SHA2_10_256", 10, 32, list(range(1 << 10)), 200),
    ("XMSS-SHA2_20_256 (first 20,000)", 20, 32, list(range(20000)), 10),
    ("Alpenglow Ax, one vote type, one epoch", 19, 24, [16 * s for s in range(18000)], 10),
]
LOSS = [0.0, 0.01, 0.05, 0.10]


def main():
    n = selftest()
    print(f"self-test passed: every path rebuilt for a {n}-leaf tree\n")
    rows = []
    for name, h, nbytes, indices, trials in SCENARIOS:
        for p in LOSS:
            print(f"### {name}, loss {p:.0%}\n")
            print("| Strategy | Mean nodes | Mean bytes | p99 nodes | Max nodes | Recoveries per 1,000 |")
            print("|---|---|---|---|---|---|")
            for kind, label, k in STRATEGIES:
                rng = random.Random(1)
                allc, rec = [], 0
                for _ in range(trials if p else 1):
                    c, r = run(h, indices, p, kind, k, rng)
                    allc += c
                    rec += r
                mean = sum(allc) / len(allc)
                row = [name, p, label, round(mean, 3), round(mean * nbytes, 1),
                       pct(allc, 0.99), max(allc), round(1000 * rec / len(allc), 2)]
                rows.append(row)
                print(f"| {label} | {row[3]:.2f} | {row[4]:.1f} | {row[5]} | {row[6]} | {row[7]:.2f} |")
            print()
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "preliminary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scenario", "loss", "strategy", "mean_nodes", "mean_bytes",
                    "p99_nodes", "max_nodes", "recoveries_per_1000"])
        w.writerows(rows)


if __name__ == "__main__":
    main()
