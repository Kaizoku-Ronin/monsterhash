# Cross-Mix Differential Containment

## A conditional counting argument for the deterministic differentials in `cross_mix_v07`

**Author:** Roger Tano (MTFT Research Program), argument drafted with Claude Opus
**Date:** July 2026
**Status:** Research memo. Establishes a *conditional* containment bound, not the unconditional bound suggested in earlier review. Companion to `FEISTEL_BS_SECURITY_MEMO.md`.

---

## 0. The claim, and a correction to an earlier suggestion

An earlier reviewer (Copilot) suggested this could be proved unconditionally:

> "The Feistel network guarantees that any pair of inputs differing in the R half produces 2⁶¹−1 possible output pairs; therefore Pr[differential survives] ≈ 2⁻⁶¹."

**That argument is not sound as stated.** The phrase "produces 2⁶¹−1 possible output pairs" is an assertion about how BS spreads a difference, and that spreading is precisely what depends on BS's differential behaviour — the very thing that is not yet proved (see companion memo, the BS-PRF assumption). The suggested proof assumes its conclusion: it treats BS as if it were a random function in exactly the step where BS's non-ideality is the open question.

This memo gives the honest version: a containment bound **conditional on** BS's differential probability `δ_d`. This is weaker than an unconditional proof but is actually correct, and it has the same practical virtue Copilot was reaching for — it converts a full-permutation measurement into a statement about a single small component.

---

## 1. The deterministic differentials

`cross_mix_v07` has, by direct computation, deterministic input→output differentials when only one entry is perturbed and the BS-derived perturbation term is unchanged. Specifically (from the cryptanalysis battery, Attack 1):

```
Δa = +1, others fixed   →   output differential (1, 0, 143, 0)   with P = 1
Δc = +1, others fixed   →   output differential (196883, 0, 28154270, 0)  with P = 1
```

These are deterministic *within `cross_mix_v07` in isolation*. The reason is structural: the nonlinear perturbation `(delta_x, delta_y) = BS(b, d)` in `cross_mix_v07` depends only on `(b, d)`. If `(b, d)` is held fixed and only `a` (or `c`) is perturbed, the BS term does not change, so the update is affine in the perturbed variable, and the differential propagates deterministically.

This is documented, benign in isolation, and the subject of this memo: we want to show it does not survive being wrapped in a full round of `permute_v07`.

---

## 2. The structure that provides containment

In the full permutation, `cross_mix_v07` (Step 3) is not applied in isolation. Each round of `permute_v07` is:

```
Step 1: SL(2,Z) multiply
Step 2: Feistel-BS          ← 4 rounds of (L,R) -> (R, L ⊞ BS(R))
Step 3: cross_mix_v07       ← the deterministic differentials live here
Step 4: bit rotation on a, d
```

The containment mechanism: **a differential that is deterministic through Step 3 must first pass through Step 2 (Feistel-BS) in the same round, and through Steps 3–4 and the next round's Step 1–2 afterward.** The claim is that the Feistel-BS step, which precedes cross-mix within the round, does not preserve the single-entry difference structure that makes the cross-mix differential deterministic.

Concretely: for the cross-mix differential to be deterministic, the difference entering cross-mix must have `(b, d)` components unchanged (so the BS perturbation term is identical for both inputs). We show that the Feistel-BS step maps a single-entry input difference to a difference that touches `(b, d)` with high probability, destroying the precondition.

---

## 3. The conditional containment bound

> **Claim (conditional).** Let `δ_d` be the maximum differential probability of the Burning Ship fold `BS` (as defined in the companion memo's BS-PRF assumption, part (a)). Then for any single-entry input difference to a full round of `permute_v07`, the probability that the difference entering Step 3 (`cross_mix_v07`) has its `(b, d)` components both zero — the precondition for a deterministic cross-mix differential — is at most
>
> `P[precondition] ≤ δ_d + 1/p`.
>
> Consequently the deterministic cross-mix differential survives one full round with probability at most `δ_d + 1/p`.

**Argument.**

1. A single-entry input difference (say `Δa ≠ 0`, others zero) first passes through Step 1 (SL(2,ℤ) multiply). This is a fixed invertible linear map, so it sends the one-hot difference to some fixed nonzero difference `Δ¹ = (Δ¹_a, Δ¹_b, Δ¹_c, Δ¹_d)` — generically with all four components nonzero, since the SL(2,ℤ) action mixes rows.

2. The difference `Δ¹` then enters Step 2 (Feistel-BS). Consider the Feistel half `R = (c, d)`. Across the 4 Feistel rounds, the update `(L, R) ↦ (R, L ⊞ BS(R))` feeds `R` through BS. For the output difference to have `(b, d) = 0` (the cross-mix precondition), the Feistel step would need to map `Δ¹` to a difference whose corresponding components vanish.

3. The event that BS maps a given nonzero input difference to a specific output difference (here, the one needed to zero out the `(b, d)` components downstream) has probability at most `δ_d` by definition of the maximum differential probability. The additional `1/p` accounts for the measure-zero case where the SL(2,ℤ) image `Δ¹` already has a vanishing relevant component before Step 2.

4. Therefore the precondition for the deterministic cross-mix differential holds with probability at most `δ_d + 1/p`, and since the differential is deterministic *only* when the precondition holds, its survival probability across the full round is bounded by the same quantity. ∎ (conditional on δ_d)

**Interpretation.** If BS is even a mediocre differential primitive — say `δ_d ≤ 2⁻⁴⁰`, far from the ideal `2⁻¹²²` but easily within reach for a piecewise-quadratic map — then the deterministic cross-mix differential survives a single round with probability at most `≈ 2⁻⁴⁰`, and after 13 rounds the compounded survival probability is negligible.

---

## 4. Why this is better than the measurement it replaces

The cryptanalysis battery reported: *"the deterministic differentials did not survive one full round in 5000/5000 trials."* That is a measurement with resolution `~1/5000 ≈ 2⁻¹²`.

The conditional bound above says: *survival probability `≤ δ_d + 1/p`.* This:

- **Does not expire.** If someone runs 2⁶⁰ trials, the bound still holds (as long as the δ_d it is conditioned on holds).
- **Reduces to one measurable/derivable quantity.** The whole containment question now rests on `δ_d`, the differential probability of BS in isolation — which, as argued in the companion memo §6, is both measurable at large scale and plausibly *derivable* analytically from BS's four-region quadratic structure.
- **Is honest about its condition.** It does not claim `2⁻⁶¹` unconditionally (which would require assuming BS is ideal). It claims exactly what follows from BS having differential probability `δ_d`, whatever that turns out to be.

This is the "derive, don't measure" upgrade — but done correctly, with the dependence on the unproven BS property made explicit rather than hidden.

---

## 5. The remaining work

To turn this conditional bound into something a reviewer fully accepts:

1. **Pin down `δ_d`.** Measure it for BS in isolation at 2²⁰–2³⁰ queries, and — the higher-value path — attempt the analytic bound from the piecewise-quadratic structure (companion memo §8, step 2). If `δ_d ≤ k/p` is derived, the containment bound becomes `≤ (k+1)/p ≈ 2⁻⁶¹`, recovering Copilot's target number *as a theorem conditional on a derived (not assumed) δ_d*.

2. **Formalise step 2 of the argument.** The claim that the SL(2,ℤ) image of a one-hot difference is generically full-support should be checked exhaustively (it is a finite check over the 262,144 possible SL(2,ℤ) actions × 4 one-hot positions).

3. **Extend to multi-entry differences.** This memo treats single-entry input differences (the ones that produce the *deterministic* cross-mix differentials). General differential cryptanalysis of the full permutation is the broader Open Problem 2 and is not resolved here.

---

## 6. Honest summary

- The deterministic cross-mix differentials are real and structural (BS perturbation depends only on `(b,d)`). ✔
- They are **contained** by the surrounding round — but the containment is **conditional on** BS's differential probability `δ_d`, not unconditional. ◑
- The earlier suggested unconditional proof was unsound (it assumed BS ideal in the step where BS non-ideality is the open question). This memo corrects that.
- The containment now rests on a single quantity `δ_d`, which is measurable and plausibly derivable — reducing a full-permutation property to a small-component property, which is the right direction.

The bound `≤ δ_d + 1/p` is the honest statement. If the analytic `δ_d ≤ k/p` bound is completed (tractable, given BS's quadratic structure), this becomes an unconditional `≈ 2⁻⁶¹` containment theorem — but that step has to be done, not assumed.

---

*Companion: `FEISTEL_BS_SECURITY_MEMO.md` (Open Problem 1, the BS-PRF assumption).*
