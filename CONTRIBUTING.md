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

Two reviews have looked at this so far. Two aligned reviews are **not** the same
as a commons. The open questions a fresh, adversarial reviewer should push on:

1. The v0.7 Feistel step uses **3 rounds with a deterministic round function**.
   Luby–Rackoff assumes a *random* round function, so the CPA-security theorem
   does not strictly apply. Is there an attack that exploits this? Would 4 rounds
   help?
2. **Asymmetric rotation:** only entries `a` and `d` are bit-rotated; `b` and `c`
   never are. Is this exploitable?
3. Does the deterministic single-step differential in `cross_mix_v07` compose
   into anything across multiple blocks?

## Bit-exactness is a hard invariant

The Rust core and the Python reference must produce **identical bytes** for every
input. Any change to the construction must update both, plus the test vectors in
`python/tests/reference_v07.json`. CI (`verify.py`) fails the build on any
mismatch. Do not merge a change that diverges the two implementations.

Regenerate vectors after an intentional construction change:

```bash
cd python && python mtft/monster_hash_v07.py   # rewrites reference_v07.json
```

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
