"""
Efficiency and statistical-variance benchmark: RRPBA vs standard AES-128.

Both ciphers are pure-Python reference implementations sharing the same coding
style and key schedule, so the comparison isolates the algorithmic differences
that define RRPBA: a reduced round count (6 vs 10 for 128-bit keys) and the
removal of the MixColumns transform in favour of a byte-wise bit permutation.

Reports, per payload size, over N independent runs:
  - mean encryption time (ms) and standard deviation
  - throughput (MB/s)
  - peak memory footprint of the encryption (KB, via tracemalloc)
Addresses Reviewer A's requests for computational-efficiency comparison and
statistical analysis (variance across runs).
"""

import time
import statistics
import tracemalloc
import csv
import os

from rrpba import RRPBA
from aes_ref import AES128

KEY = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
       0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c]
IV = [0x00] * 16
OUTPUT_DIR = "output"

PAYLOAD_SIZES = [1024, 8 * 1024, 32 * 1024, 64 * 1024]  # bytes
N_RUNS = 12


def make_payload(nbytes, seed=123):
    import numpy as np
    rng = np.random.default_rng(seed)
    return [int(x) for x in rng.integers(0, 256, nbytes)]


def time_cipher(cipher_factory, payload, n_runs):
    times = []
    for _ in range(n_runs):
        c = cipher_factory()
        t0 = time.perf_counter()
        c.encrypt(payload)
        times.append((time.perf_counter() - t0) * 1000.0)  # ms
    return times


def peak_memory_kb(cipher_factory, payload):
    tracemalloc.start()
    c = cipher_factory()
    c.encrypt(payload)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak / 1024.0


def run():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    print(f"Rounds: RRPBA-128 = {RRPBA(KEY).rounds}, AES-128 = {AES128.ROUNDS}")
    print(f"Runs per point: {N_RUNS}\n")
    print(f"{'Payload':>10} {'Cipher':>8} {'mean ms':>10} {'std ms':>9} "
          f"{'MB/s':>8} {'peakKB':>9}")
    print("-" * 60)

    rows = []
    for size in PAYLOAD_SIZES:
        payload = make_payload(size)
        for name, factory in [("RRPBA", lambda: RRPBA(KEY, IV)),
                              ("AES128", lambda: AES128(KEY, IV))]:
            times = time_cipher(factory, payload, N_RUNS)
            mean_ms = statistics.mean(times)
            std_ms = statistics.stdev(times) if len(times) > 1 else 0.0
            mbps = (size / (1024 * 1024)) / (mean_ms / 1000.0)
            peak_kb = peak_memory_kb(factory, payload)
            rows.append({
                "payload_bytes": size, "cipher": name,
                "mean_ms": round(mean_ms, 3), "std_ms": round(std_ms, 3),
                "throughput_mbps": round(mbps, 4), "peak_kb": round(peak_kb, 1),
            })
            print(f"{size:>10} {name:>8} {mean_ms:>10.3f} {std_ms:>9.3f} "
                  f"{mbps:>8.3f} {peak_kb:>9.1f}")

    # Speedup summary
    print("\nSpeedup (AES mean / RRPBA mean) per payload:")
    for size in PAYLOAD_SIZES:
        r = next(x for x in rows if x["payload_bytes"] == size and x["cipher"] == "RRPBA")
        a = next(x for x in rows if x["payload_bytes"] == size and x["cipher"] == "AES128")
        print(f"  {size:>8} bytes: {a['mean_ms'] / r['mean_ms']:.2f}x faster")

    csv_path = os.path.join(OUTPUT_DIR, "efficiency_results.csv")
    with open(csv_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    print(f"\nSaved: {csv_path}")


if __name__ == "__main__":
    run()
