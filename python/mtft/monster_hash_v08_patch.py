"""
MonsterHash v0.8 — Patched Construction
========================================

v0.8 = these v0.7 fixes with the Feistel round count raised 3 -> 4 (see
feistel_bs_step below, and cryptanalysis/FEISTEL_BS_SECURITY_MEMO.md section 7).
The 4th round changes every digest: v0.8 is not compatible with v0.7.

Addresses three findings from the Kimi cryptanalysis (April 2026):

  F1. F is not a bijection near p/2 (BS fold has local collisions).
      → Fix: wrap BS in a 3-round Feistel network. Feistel makes any
        round function into a permutation regardless of whether the
        round function is itself bijective. The Burning Ship character
        is preserved as the source of nonlinearity; the bijectivity
        is guaranteed by structure.

  F2. The (a, c) channel of cross-mix is purely linear over F_p.
      → Fix: cross-feed entries b and d into the (a, c) update using
        Wieferich-prime multipliers. All four entries now contribute
        to every cross-mix output.

  F3. Round key formula key = RC ⊕ r·φ ⊕ B lets attacker control
      round keys directly via choice of message block B.
      → Fix: hash the message block into the round key via a small
        BS-based mixing function. Attacker no longer has direct
        XOR control over the round key.

This module is INDEPENDENT of the digest module — it does not import it.
Run it standalone to verify the patches. monster_hash_v08.py inlines the
same primitives; tests assert the two agree.

Roger Tano · MTFT Research Program
v0.7 fixes: April 2026 · v0.8 (Feistel 3 -> 4): July 2026
"""

from __future__ import annotations
import math
import random


# ═══════════════════════════════════════════════════════════════
#  Constants (unchanged from v0.6.0)
# ═══════════════════════════════════════════════════════════════

_MODULUS = (1 << 61) - 1   # M_61 Mersenne prime
_OUTPUT_MOD = (1 << 64) - 59
_HALF = _MODULUS // 2

# SL(2,Z) generators
_S = (0, -1, 1, 0)
_T = (1, 1, 0, 1)
_I = (1, 0, 0, 1)

# MTFT structural constants
_STRUCTURAL = [143, 168, 196883, 1093, 3511, 78, 744]

# j-function coefficients for round constants
_J_COEFFS = [
    744, 196884, 21493760, 864299970, 20245856256,
    333202640600, 4252023300096, 44656994071935,
    401490886656000, 3176440229784420, 22567393309593600,
    146211911499519294, 874313719685775360,
]


def _compute_weight(n: int) -> float:
    s = 0.0
    for d in range(1, n + 1):
        if n % d == 0:
            s += math.log(d) / d
    return s


_ROUND_CONSTANTS = []
for i, jc in enumerate(_J_COEFFS):
    w = _compute_weight(i + 2)
    w_int = int(w * 2**48) & 0xFFFFFFFFFFFFFFFF
    _ROUND_CONSTANTS.append(jc ^ w_int)


# ═══════════════════════════════════════════════════════════════
#  Matrix arithmetic (unchanged)
# ═══════════════════════════════════════════════════════════════

def _mat_mul(A, B):
    a1, b1, c1, d1 = A
    a2, b2, c2, d2 = B
    return (a1*a2 + b1*c2, a1*b2 + b1*d2, c1*a2 + d1*c2, c1*b2 + d1*d2)


def _mat_mod(M, mod):
    return (M[0] % mod, M[1] % mod, M[2] % mod, M[3] % mod)


def _s_power(n):
    n = n % 4
    if n == 0: return _I
    if n == 1: return _S
    if n == 2: return (-1, 0, 0, -1)
    return (0, 1, -1, 0)


def _t_power(n):
    return (1, n, 0, 1)


# ═══════════════════════════════════════════════════════════════
#  The Burning Ship fold (unchanged — kept as nonlinear primitive,
#  but no longer required to be bijective)
# ═══════════════════════════════════════════════════════════════

def bs_fold(x: int, y: int, mod: int = _MODULUS) -> tuple[int, int]:
    """
    The original BS fold from v0.6.0. NOT a bijection — has local
    collisions of the form (u, v) ≅ (-u-1, v±) near p/2.

    Used here only as the nonlinear round-function inside a Feistel
    network, where its non-injectivity does not propagate.
    """
    ax = abs(x % mod - mod // 2)
    ay = abs(y % mod - mod // 2)
    new_x = (ax * ax - ay * ay + x) % mod
    new_y = (2 * ax * ay + y) % mod
    return new_x, new_y


# ═══════════════════════════════════════════════════════════════
#  FIX F1 — Feistel-BS step (provably bijective)
# ═══════════════════════════════════════════════════════════════

def feistel_bs_step(a: int, b: int, c: int, d: int,
                    mod: int = _MODULUS,
                    rounds: int = 4) -> tuple[int, int, int, int]:
    """
    Replacement for v0.6.0 Step 2.

    Four-round Feistel network with BS as the round function.
    State viewed as halves: L = (a, b), R = (c, d).

    Each round:  L_new = R                       (swap)
                 R_new = L + BS(R) (mod p)       (Feistel update)

    Bijective by construction (3 rounds of swap+add). Inverse:
                 R = L_new
                 L = R_new - BS(L_new)

    ROUND COUNT — why 4, not 3:

    Luby–Rackoff (1988) proved that a 3-round Feistel network with
    *random independent* round functions is a PRP secure against
    chosen-PLAINTEXT attack (CPA), and 4 rounds gives security against
    chosen-CIPHERTEXT attack (CCA / super-pseudorandomness).

    Two reasons we run 4, not the genus-suggested 3:

      1. BS is NOT a random function. It is a fixed, public,
         deterministic map. The Luby–Rackoff theorem does not directly
         apply (see FEISTEL_BS_SECURITY_MEMO.md, Open Problem 1). When
         the round function falls short of ideal randomness, an extra
         round buys back margin. This is the cheap hedge against the
         one theoretical question we cannot yet close.

      2. A sponge permutation must be reasoned about in both directions
         (absorb forward; an attacker reasons backward), so the
         CCA-strength 4-round variant is the honest floor, not the
         CPA-only 3-round one.

    The genus-3 aesthetic is sacrificed for the security margin. If a
    future proof establishes that 3-round Feistel-BS is CCA-secure, this
    can revert to 3.
    """
    L = (a, b)
    R = (c, d)

    for _ in range(rounds):
        Tx, Ty = bs_fold(R[0], R[1], mod)
        new_R = ((L[0] + Tx) % mod, (L[1] + Ty) % mod)
        L, R = R, new_R

    return (L[0], L[1], R[0], R[1])


def feistel_bs_step_inverse(a: int, b: int, c: int, d: int,
                            mod: int = _MODULUS,
                            rounds: int = 4) -> tuple[int, int, int, int]:
    """
    Inverse of feistel_bs_step. Must use the same `rounds` value.

    Forward step: (L, R) -> (R, L + BS(R))
    Inverse step: (L', R') -> (R' - BS(L'), L')
    """
    L = (a, b)
    R = (c, d)

    for _ in range(rounds):
        Tx, Ty = bs_fold(L[0], L[1], mod)
        L_old = ((R[0] - Tx) % mod, (R[1] - Ty) % mod)
        R_old = L
        L, R = L_old, R_old

    return (L[0], L[1], R[0], R[1])


# ═══════════════════════════════════════════════════════════════
#  FIX F2 — Cross-channel cross-mix (breaks (a,c) linearity)
# ═══════════════════════════════════════════════════════════════

def cross_mix_v07(a: int, b: int, c: int, d: int,
                  mod: int = _MODULUS) -> tuple[int, int, int, int]:
    """
    Replacement for v0.6.0 Step 3.

    Old design: (a, c) channel was purely linear over F_p:
        a := a + 196883·c
        c := c + 143·a_new                       ← only depends on a, c
    Kimi exploited this: 3/4 of the permutation was linear.

    New design: BS-fold (b, d) and use the result as an additive
    perturbation to the (a, c) update. BS is nonlinear in F_p
    (the abs-then-square step does not commute with mod-p addition),
    so the (a, c) channel becomes a nonlinear function of (a, b, c, d).

    Bijectivity is preserved: the sequential update structure
        a := a + linear(c) + nonlinear_delta(b₀, d₀)
        b := b ⊕ linear(d)                       ← uses ORIGINAL d
        c := c + linear(a_new) + nonlinear_delta(b₀, d₀)
        d := d ⊕ linear(b_new)                   ← uses UPDATED b
    is invertible because (b₀, d₀) are recoverable from (b_new, d_new)
    using only the linear/XOR steps, and once (b₀, d₀) are known the
    BS delta is recomputable, then (a₀, c₀) recovered via inverse of
    the v0.6 cross-mix matrix [[1, 196883], [143, 1+143·196883]]
    (which has determinant 1).
    """
    # Compute nonlinear delta from ORIGINAL (b, d) via BS
    delta_x, delta_y = bs_fold(b, d, mod)

    # Sequential cross-mix with BS delta as the nonlinearity source
    a_new = (a + c * 196883 + delta_x) % mod
    b_new = (b ^ ((d * 744) % mod)) % mod        # XOR with original d
    c_new = (c + a_new * 143 + delta_y) % mod    # uses updated a
    d_new = (d ^ ((b_new * 168) % mod)) % mod    # XOR with updated b

    return a_new, b_new, c_new, d_new


# ═══════════════════════════════════════════════════════════════
#  FIX F3 — Round-key derivation (removes attacker control)
# ═══════════════════════════════════════════════════════════════

def derive_round_key_v07(rc: int, r: int, block: int,
                         mod: int = _MODULUS) -> int:
    """
    Replacement for v0.6.0 round-key formula:
        key = RC_r ⊕ r·φ ⊕ B   (attacker-controlled via B)

    New: pass block through a mini-BS mixer first, so attacker
    cannot directly set key via choice of B. The mini-mixer is
    cheap (one BS + one multiplication) and breaks the linear
    relationship between B and the round key.

    Specifically: key = RC_r ⊕ φ_r ⊕ MIX(block) where MIX is a
    fixed nonlinear scrambler.
    """
    GOLDEN = 0x9E3779B97F4A7C15

    # MIX: split block, BS-fold halves, recombine
    hi = (block >> 32) & 0xFFFFFFFF
    lo = block & 0xFFFFFFFF
    # Lift to F_p with offsets to land near p/2 (where BS is most active)
    x = (hi + _HALF) % mod
    y = (lo + _HALF) % mod
    mx, my = bs_fold(x, y, mod)
    mix = ((mx ^ my) * GOLDEN) & 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF  # 96-bit
    mix = mix & 0xFFFFFFFFFFFFFFFF  # truncate to 64

    return (rc ^ (r * GOLDEN) ^ mix) & 0xFFFFFFFFFFFFFFFF


# ═══════════════════════════════════════════════════════════════
#  Patched permutation F (v0.7)
# ═══════════════════════════════════════════════════════════════

def permute_v07(state: tuple, round_key: int,
                mod: int = _MODULUS) -> tuple[int, int, int, int]:
    """
    The patched 4-step F.

    Step 1: SL(2,Z) multiplication           (unchanged)
    Step 2: Feistel-BS (NEW — bijective)     (FIX F1)
    Step 3: Cross-channel cross-mix (NEW)    (FIX F2)
    Step 4: Bit rotation on a, d             (unchanged)
            [open question: should b, c also be rotated?]
    """
    a, b, c, d = state

    # Step 1 — SL(2,Z) action (unchanged)
    s_exp = (round_key & 0x3) + 1
    t_exp = ((round_key >> 2) & 0xFFFF) + 1
    action = _mat_mul(_s_power(s_exp), _t_power(t_exp))
    state = _mat_mul(state, action)
    state = _mat_mod(state, mod)
    a, b, c, d = state

    # Step 2 — Feistel-BS (FIX F1: provably bijective)
    a, b, c, d = feistel_bs_step(a, b, c, d, mod)

    # Step 3 — Cross-channel mix (FIX F2: breaks (a,c) linearity)
    a, b, c, d = cross_mix_v07(a, b, c, d, mod)

    # Step 4 — Bit rotation (unchanged; flagged for future review)
    shift = (round_key >> 18) % 53 + 5
    a = ((a << shift) | (a >> (61 - shift))) & ((1 << 61) - 1)
    d = ((d << (61 - shift)) | (d >> shift)) & ((1 << 61) - 1)

    return (a % mod, b % mod, c % mod, d % mod)


# ═══════════════════════════════════════════════════════════════
#  Verification harness — tests the F1, F2, F3 fixes
# ═══════════════════════════════════════════════════════════════

def test_F1_bijectivity_near_pmid(samples: int = 30000,
                                   range_radius: int = 8) -> dict:
    """
    Reproduces Kimi's bijectivity probe. v0.6.0 F shows ~5% collision
    rate near p/2 with weak keys. v0.7 should show 0%.

    Tests both the v0.7 permute and Kimi's exact attack vectors:
      • key=0   (Kimi v1: 1.03%, v2: 19.025%)
      • key=4   (Kimi v1: 3.87%, v2: 3.87%)
      • key=RC0 (natural; Kimi: 0%)
    """
    base = _HALF
    results = {}

    for key in [0, 1, 2, 3, 4, 5, 100, 1000, _ROUND_CONSTANTS[0]]:
        seen = {}
        collisions = 0
        for _ in range(samples):
            state = tuple((base + random.randint(-range_radius, range_radius)) % _MODULUS
                          for _ in range(4))
            out = permute_v07(state, key)
            if out in seen and seen[out] != state:
                collisions += 1
            else:
                seen[out] = state
        rate = 100.0 * collisions / samples
        results[f"key={key}"] = f"{rate:.3f}%"

    return results


def test_F1_bijectivity_full_absorb(samples: int = 10000) -> dict:
    """
    Reproduces Kimi's full-absorb_block attack: force key_0 = 4 by
    setting B = RC_0 ⊕ 4. v0.6.0 showed 5.32% collision after 13 rounds.
    v0.7 should show 0% because Step 2 is now bijective.

    NOTE: Even with v0.7, this only tests one block of the full
    absorb. A real absorb_block does injection then 13× permute.
    Here we test 13× permute to isolate the F2-step fix.
    """
    base = _HALF
    results = {}

    for forced_key in [0, 4]:
        seen = {}
        collisions = 0
        for _ in range(samples):
            state = tuple((base + random.randint(-8, 8)) % _MODULUS
                          for _ in range(4))
            # Run 13 rounds with the forced key
            s = state
            for _ in range(13):
                s = permute_v07(s, forced_key)
            if s in seen and seen[s] != state:
                collisions += 1
            else:
                seen[s] = state
        rate = 100.0 * collisions / samples
        results[f"forced_key={forced_key}"] = f"{rate:.3f}%"

    return results


def test_F2_ac_channel_nonlinearity(trials: int = 2000) -> dict:
    """
    Tests that the new cross_mix_v07 is NOT additive on (a, c).

    For a linear function L: L(a₁+a₂, c₁+c₂) = L(a₁,c₁) + L(a₂,c₂).
    A nonlinear function violates this for at least some inputs.

    Old cross-mix: 0 violations in 1000 trials (perfectly linear).
    New cross-mix should show ~100% violations.
    """
    p = _MODULUS
    violations = 0
    for _ in range(trials):
        a1 = random.randint(0, p - 1)
        b1 = random.randint(0, p - 1)
        c1 = random.randint(0, p - 1)
        d1 = random.randint(0, p - 1)
        a2 = random.randint(0, p - 1)
        b2 = random.randint(0, p - 1)
        c2 = random.randint(0, p - 1)
        d2 = random.randint(0, p - 1)

        out1 = cross_mix_v07(a1, b1, c1, d1)
        out2 = cross_mix_v07(a2, b2, c2, d2)
        out_sum = cross_mix_v07((a1 + a2) % p, (b1 + b2) % p,
                                (c1 + c2) % p, (d1 + d2) % p)
        # Compare a-channel additivity (just the (a,c)-projection)
        expected_a = (out1[0] + out2[0]) % p
        expected_c = (out1[2] + out2[2]) % p
        if out_sum[0] != expected_a or out_sum[2] != expected_c:
            violations += 1

    return {
        "trials": trials,
        "violations": violations,
        "violation_rate": f"{100.0 * violations / trials:.2f}%",
        "interpretation": ("≥ 99% violations means cross-mix is genuinely nonlinear; "
                           "0% means still linear (failure)"),
    }


def test_F3_round_key_decoupling(trials: int = 1000) -> dict:
    """
    Tests that the new round-key derivation removes the direct
    attacker control: B → key should be nonlinear.

    For each of {0, 1, 4, 5}, compute B such that the OLD formula
    would give that as the round key. Then evaluate the NEW formula
    with that B. The new key should NOT be the requested value.
    """
    rc0 = _ROUND_CONSTANTS[0]
    rcs = []
    for target_key in [0, 1, 4, 5]:
        # In OLD formula: B = rc0 ⊕ target_key would force key_0 = target_key
        B = rc0 ^ target_key
        new_key = derive_round_key_v07(rc0, 0, B)
        rcs.append({
            "attacker_target": target_key,
            "old_formula_key": target_key,    # would have been controllable
            "new_formula_key_low_bits": new_key & 0xFF,
            "controllable": (new_key & 0x3) == target_key,
        })
    n_controllable = sum(1 for r in rcs if r["controllable"])
    return {
        "trials": rcs,
        "attacks_succeeded": n_controllable,
        "interpretation": ("attacks_succeeded should be ≪ 4; ideally 0–1 by chance. "
                           "If 4, the new derivation does not break attacker control."),
    }


def test_feistel_bs_inverse(trials: int = 1000) -> dict:
    """
    Sanity check: feistel_bs_step is invertible. Random states
    should round-trip to themselves under step-then-inverse.
    """
    failures = 0
    for _ in range(trials):
        state = tuple(random.randint(0, _MODULUS - 1) for _ in range(4))
        forward = feistel_bs_step(*state)
        back = feistel_bs_step_inverse(*forward)
        if back != state:
            failures += 1
    return {"trials": trials, "round_trip_failures": failures}


# ═══════════════════════════════════════════════════════════════
#  Entry point
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("=" * 72)
    print("MonsterHash v0.7 patch — verification battery")
    print("=" * 72)

    print("\n[F1] Single-permute bijectivity probe (Kimi reproduction)")
    print("     v0.6.0 showed 1–19% collision rate; v0.7 target: 0%")
    print("-" * 72)
    r1 = test_F1_bijectivity_near_pmid(samples=20000)
    for k, v in r1.items():
        print(f"     {k:25s} : {v}")

    print("\n[F1] Full 13-round bijectivity probe (Kimi's main attack)")
    print("     v0.6.0 showed 5.32% with forced weak key; v0.7 target: 0%")
    print("-" * 72)
    r1b = test_F1_bijectivity_full_absorb(samples=5000)
    for k, v in r1b.items():
        print(f"     {k:25s} : {v}")

    print("\n[F2] (a,c) channel nonlinearity")
    print("     v0.6.0: 0% violations (linear); v0.7 target: ≥ 99% violations")
    print("-" * 72)
    r2 = test_F2_ac_channel_nonlinearity(trials=1000)
    for k, v in r2.items():
        print(f"     {k:25s} : {v}")

    print("\n[F3] Round-key attacker control")
    print("     v0.6.0: 100% controllable; v0.7 target: ~25% (random)")
    print("-" * 72)
    r3 = test_F3_round_key_decoupling()
    print(f"     attacks succeeded: {r3['attacks_succeeded']}/4")
    for entry in r3['trials']:
        print(f"        target={entry['attacker_target']} "
              f"new_key_low_bits={entry['new_formula_key_low_bits']} "
              f"controllable={entry['controllable']}")

    print("\n[Sanity] Feistel-BS inverse round-trip")
    print("-" * 72)
    rs = test_feistel_bs_inverse(trials=500)
    print(f"     round-trip failures: {rs['round_trip_failures']}/{rs['trials']}")

    print("\n" + "=" * 72)
    print("If F1 shows 0% collisions, F2 shows ≥ 99% violations, F3 shows ≤ 1/4")
    print("attacks succeeding, and sanity shows 0 failures — the patch holds.")
    print("=" * 72)
