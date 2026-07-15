"""
Benchmark: 3-round vs 4-round Feistel-BS.

Measures:
  1. Throughput cost of the extra round (per-permutation timing).
  2. Confirms F1 (bijectivity), the round-trip inverse, and the
     avalanche/diffusion quality hold at 4 rounds just as at 3.

This is the evidence for the 3->4 decision: if the cost is small and
the security properties are unchanged-or-better, 4 rounds is free margin.
"""

import time
import random
import statistics
from mtft.monster_hash_v08_patch import (
    feistel_bs_step, feistel_bs_step_inverse, permute_v07,
    _MODULUS, _HALF, _ROUND_CONSTANTS,
)


def bench_feistel(rounds: int, n: int = 200_000) -> float:
    """Return nanoseconds per feistel_bs_step call."""
    states = [tuple(random.randint(0, _MODULUS - 1) for _ in range(4))
              for _ in range(1000)]
    t0 = time.perf_counter()
    for i in range(n):
        s = states[i % 1000]
        feistel_bs_step(*s, rounds=rounds)
    t1 = time.perf_counter()
    return (t1 - t0) / n * 1e9


def bijectivity_near_pmid(rounds: int, samples: int = 30_000,
                          radius: int = 8) -> float:
    """Collision rate of feistel_bs_step near p/2. Should be 0% (bijective)."""
    seen = {}
    collisions = 0
    for _ in range(samples):
        s = tuple((_HALF + random.randint(-radius, radius)) % _MODULUS
                  for _ in range(4))
        out = feistel_bs_step(*s, rounds=rounds)
        if out in seen and seen[out] != s:
            collisions += 1
        else:
            seen[out] = s
    return 100.0 * collisions / samples


def roundtrip_check(rounds: int, trials: int = 5000) -> int:
    """Feistel forward-then-inverse should be identity. Return failures."""
    fails = 0
    for _ in range(trials):
        s = tuple(random.randint(0, _MODULUS - 1) for _ in range(4))
        fwd = feistel_bs_step(*s, rounds=rounds)
        back = feistel_bs_step_inverse(*fwd, rounds=rounds)
        if back != s:
            fails += 1
    return fails


def feistel_avalanche(rounds: int, trials: int = 3000) -> dict:
    """
    Single-bit input flip -> output bit-flip count for feistel_bs_step.
    Ideal for a 244-bit state (4x61) is ~122 bits flipped.
    Measures whether 4 rounds diffuses at least as well as 3.
    """
    flips = []
    for _ in range(trials):
        s = tuple(random.randint(0, _MODULUS - 1) for _ in range(4))
        # flip a random bit in a random word
        w = random.randint(0, 3)
        bit = random.randint(0, 60)
        s2 = list(s)
        s2[w] ^= (1 << bit)
        s2 = tuple(x % _MODULUS for x in s2)

        o1 = feistel_bs_step(*s, rounds=rounds)
        o2 = feistel_bs_step(*s2, rounds=rounds)
        hd = sum(bin(o1[k] ^ o2[k]).count("1") for k in range(4))
        flips.append(hd)
    return {
        "mean": statistics.mean(flips),
        "stdev": statistics.pstdev(flips),
        "min": min(flips),
        "max": max(flips),
    }


if __name__ == "__main__":
    print("=" * 68)
    print("Feistel-BS: 3-round vs 4-round comparison")
    print("=" * 68)

    print("\n[1] Throughput (ns per feistel_bs_step call)")
    print("-" * 68)
    t3 = bench_feistel(3)
    t4 = bench_feistel(4)
    print(f"     3 rounds : {t3:8.1f} ns")
    print(f"     4 rounds : {t4:8.1f} ns")
    print(f"     overhead : {100*(t4-t3)/t3:+.1f}%  "
          f"({t4-t3:.1f} ns/call absolute)")
    print(f"     note: feistel is ~1 of 4 steps in permute, so the")
    print(f"     whole-hash overhead is smaller than this figure.")

    # Whole-permutation impact
    print("\n[2] Whole-permutation throughput impact")
    print("-" * 68)
    # temporarily can't swap rounds inside permute_v07 (hardcoded via default),
    # so measure permute directly — it uses feistel default=4 now
    states = [tuple(random.randint(0, _MODULUS - 1) for _ in range(4))
              for _ in range(1000)]
    N = 100_000
    t0 = time.perf_counter()
    for i in range(N):
        permute_v07(states[i % 1000], _ROUND_CONSTANTS[0])
    t1 = time.perf_counter()
    per_perm = (t1 - t0) / N * 1e9
    print(f"     permute_v07 (4-round feistel) : {per_perm:8.1f} ns/call")
    print(f"     est. per 64-bit block (13x)   : {13*per_perm/1000:8.1f} us")

    print("\n[3] Bijectivity near p/2 (Kimi's attack region)")
    print("     Target: 0.000% at both round counts")
    print("-" * 68)
    b3 = bijectivity_near_pmid(3)
    b4 = bijectivity_near_pmid(4)
    print(f"     3 rounds : {b3:.4f}%")
    print(f"     4 rounds : {b4:.4f}%")

    print("\n[4] Round-trip inverse (forward then inverse == identity)")
    print("-" * 68)
    r3 = roundtrip_check(3)
    r4 = roundtrip_check(4)
    print(f"     3 rounds : {r3}/5000 failures")
    print(f"     4 rounds : {r4}/5000 failures")

    print("\n[5] Feistel diffusion (single-bit avalanche, ideal ~122/244)")
    print("-" * 68)
    a3 = feistel_avalanche(3)
    a4 = feistel_avalanche(4)
    print(f"     3 rounds : mean={a3['mean']:.1f}  std={a3['stdev']:.1f}  "
          f"range=[{a3['min']},{a3['max']}]")
    print(f"     4 rounds : mean={a4['mean']:.1f}  std={a4['stdev']:.1f}  "
          f"range=[{a4['min']},{a4['max']}]")

    print("\n" + "=" * 68)
    print("DECISION CRITERION:")
    print("  If [1] overhead is modest, [3]/[4] both clean, and [5] shows")
    print("  4-round diffusion >= 3-round, then 4 rounds is free margin")
    print("  against the deterministic-round-function gap (Open Problem 1).")
    print("=" * 68)
