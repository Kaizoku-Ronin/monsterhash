# Contributing to MonsterHash

MonsterHash is a research hash function. Its value to anyone depends on it being
examined by people who did not build it. That makes cryptanalysis the most
valuable contribution you can make here — more valuable than features.

## The standing invitation: break it

The construction, the reference implementation, and the full cryptanalysis trail
are in this repository precisely so they can be attacked. If you find a
distinguisher, a collision path, a weak-key class, a bias, or any deviation from
random-oracle behaviour, please open an issue — negative results are the point,
not an embarrassment.

What has already been examined (see `cryptanalysis/`):

- **v0.6** had three confirmed weaknesses: a non-bijective permutation near
  `p/2`, a linear `(a,c)` channel, and attacker-controllable round keys.
- **v0.7** closes all three (Feistel-BS wrapper, nonlinear cross-mix, round-key
  mixer) and this is verified in `02_patch_assessment_v07.md`.
- **v0.8** raises the Feistel round count 3 → 4, for the CCA (strong-PRP)
  Luby–Rackoff margin rather than the CPA-only one. Rationale, cost, and the
  conditional security argument: `FEISTEL_BS_SECURITY_MEMO.md`.

Two reviews have looked at this so far. Two aligned reviews are **not** the same
as a commons. The open questions a fresh, adversarial reviewer should push on:

1. **The round function is not random** (the central open problem). BS is a fixed,
   public, *piecewise-quadratic* map, so Luby–Rackoff does not directly apply.
   `FEISTEL_BS_SECURITY_MEMO.md` reduces the step's strong-PRP security to a stated
   **BS-PRF assumption** on BS alone: bounded differential probability `δ_d`,
   near-uniformity `δ_c`, and no efficient distinguisher `ε_prf`. The first two are
   measurable; the third is not. **Given BS's low algebraic degree, is there a
   distinguisher that refutes the assumption, or a reason the reduction is
   unsound?** That is the narrow question we most want answered. (v0.8 went to 4
   rounds as the standard hedge — it does not close this.)
2. **Asymmetric rotation:** only entries `a` and `d` are bit-rotated; `b` and `c`
   never are. Is this exploitable? *(Still fully open — no memo addresses this.)*
3. Does the deterministic single-step differential in `cross_mix_v07` compose
   into anything across multiple blocks? `CROSS_MIX_CONTAINMENT_MEMO.md` gives a
   *conditional* bound: survival `≤ δ_d + 1/p` per round — again resting on `δ_d`.
   **The open work is pinning `δ_d`**, ideally by deriving it analytically from
   BS's four-region quadratic structure rather than measuring it.

Note the shape of this: two of the three open questions now collapse onto one
small object — the differential/PRF quality of the Burning Ship fold on `(F_p)²`.
That is deliberately the most attackable surface we can offer.

## Bit-exactness is a hard invariant

The Rust core and the Python reference must produce **identical bytes** for every
input. Any change to the construction must update both, plus the test vectors in
`python/tests/reference_v08.json`. CI (`verify.py`) fails the build on any
mismatch. Do not merge a change that diverges the two implementations.

This is not hypothetical: v0.8 is a one-line change (Feistel `3 → 4`) and it
altered **every** digest. A construction change is always a three-file change —
`python/mtft/monster_hash_v08.py`, `rust/src/lib.rs`, and the vectors — or the
build breaks.

Regenerate vectors after an intentional construction change:

```bash
cd python && python mtft/monster_hash_v08.py   # rewrites tests/reference_v08.json
```

`python/mtft/monster_hash_v08_patch.py` is the standalone, runnable statement of
the patched primitives (the design rationale). `monster_hash_v08.py` inlines the
same primitives for the full digest; the two must agree.

## Running the checks locally

```bash
cd rust && cargo test --release && cargo build --release
cd ../python && python verify.py
```

## Scope

This repository is the hash primitive only. The wider stack (MonsterShield,
MoonBeam, MonsterChain) lives elsewhere and depends on this. Keep changes here
focused on the hash.

## Not yet ready for production

Until an independent party who does not share the original authors' assumptions
has reviewed it, MonsterHash should not be relied on to protect anything of
value. Contributing that review is the way this stops being one person's hash and
starts being a commons.
