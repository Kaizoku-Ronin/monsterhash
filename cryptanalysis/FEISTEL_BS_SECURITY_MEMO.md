# Feistel Permutations with a Deterministic Chaotic Round Function

## A conditional security argument for the Feistel-BS step of MonsterHash

**Author:** Roger Tano (MTFT Research Program), argument drafted with Claude Opus
**Date:** July 2026
**Status:** Research memo — states an assumption and reduces Step-2 security to it. Not an unconditional proof. Intended for technical soundness review by an independent cryptographer.

---

## 0. What this memo claims, precisely

This memo does **not** prove that the Feistel-BS step of MonsterHash is a secure pseudorandom permutation.

It does three things:

1. States the exact property the Burning Ship fold would need for a Luby–Rackoff-style argument to apply (§3, the **BS-PRF assumption**).
2. Reduces the security of the Feistel-BS step to that property (§4), so the whole question collapses to a single, studiable object: how close is BS to a pseudorandom function?
3. Reports honestly what is known about that object, cites the literature on Feistel with non-ideal round functions, and names the residual gap (§5–§6).

The goal is to move the construction from *"we tested it and nothing broke"* to *"security holds if and only if BS satisfies property X, and here is what we know about X."* The second position is falsifiable, literature-connected, and reviewable. It is not a proof of security, and this memo does not pretend otherwise.

---

## 1. The construction under analysis

The Feistel-BS step operates on a state split into two halves, `L = (a, b)` and `R = (c, d)`, each in `(F_p)²` with `p = 2⁶¹ − 1`. The round function is the Burning Ship fold `BS : (F_p)² → (F_p)²`:

```
BS(x, y):
    ax = |x mod p − ⌊p/2⌋|
    ay = |y mod p − ⌊p/2⌋|
    x' = (ax² − ay² + x) mod p
    y' = (2·ax·ay + y) mod p
```

The step runs `r` Feistel rounds (r = 4 in the current design; see §7):

```
for i in 1..r:
    (L, R) ← (R, L ⊞ BS(R))          # ⊞ is componentwise addition mod p
```

where `⊞` denotes the group operation on `(F_p)²`. Because each round is `(L, R) ↦ (R, L ⊞ BS(R))`, each round is a bijection regardless of whether BS is injective (the inverse is `(L', R') ↦ (R' ⊟ BS(L'), L')`). Bijectivity of the whole step is therefore unconditional and is not what this memo is about.

The question is **pseudorandomness**: is the Feistel-BS step indistinguishable from a random permutation of `(F_p)⁴`?

---

## 2. Why Luby–Rackoff does not directly apply

The Luby–Rackoff theorem (1988), as refined by Patarin and others, states:

> If `f₁, …, f_r` are independent, uniformly random functions `{0,1}^n → {0,1}^n`, then the r-round Feistel network is:
> - indistinguishable from a random permutation under chosen-plaintext attack (CPA) for `r ≥ 3`;
> - indistinguishable under chosen-ciphertext attack (CCA, "strong PRP") for `r ≥ 4`;
> up to `O(2^{n/2})` queries.

Three hypotheses of this theorem fail for Feistel-BS, in decreasing order of severity:

**(H1) The round functions are not random.** BS is a single fixed, public, deterministic map. There is no randomness in it at all. This is the central gap.

**(H2) The round functions are not independent across rounds.** The same BS is used every round. (In the full MonsterHash permutation, the surrounding steps — SL(2,ℤ) multiply, cross-mix, rotation — differ per round via the round key, so the *effective* round function of the composed permutation does vary. But the isolated Feistel-BS step reuses BS.)

**(H3) The round function is not a uniformly random function of the full half-width.** BS operates on `(F_p)²` with additive structure, not on `{0,1}^n` with the theorem's assumed uniformity.

H1 is the one that matters. There is a substantial cryptographic literature on replacing "random" with "pseudorandom" or "structured," and it is mostly a literature of *caution*: the substitution sometimes works, sometimes needs more rounds, and sometimes fails outright. The relevant results are surveyed in §5.

---

## 3. The sufficient property: the BS-PRF assumption

The cleanest way to salvage a Luby–Rackoff-style argument is to isolate exactly what randomness is used for in the proof, and demand only that of BS.

In the Patarin-style "H-coefficient" proofs of Luby–Rackoff, the randomness of each round function is used for one purpose: to ensure that for any set of `q` distinct inputs the attacker can induce at the round-function's input, the corresponding outputs are close to uniform and collision-free, so the transcript the attacker sees is close to what a random permutation would produce. Formally, the proof needs the round function to be **ε-almost-XOR-universal-like** in the additive setting, and to have low **differential** and **collision** probabilities.

This motivates the following explicit, measurable assumption.

> **BS-PRF Assumption (parametrised by δ_d, δ_c, ε_prf).**
> The Burning Ship fold `BS : (F_p)² → (F_p)²` satisfies:
>
> **(a) Bounded differential probability.** For all nonzero input differences `Δ` and all output differences `Δ'`,
> `Pr_{u}[BS(u ⊞ Δ) ⊟ BS(u) = Δ'] ≤ δ_d`.
>
> **(b) Bounded collision / near-uniformity.** For a uniformly random `u`, the output `BS(u)` is δ_c-close to uniform on `(F_p)²` in statistical distance, and more strongly, for `q` adaptively chosen distinct inputs the outputs are collision-free except with probability `≤ (q² / 2)·δ_c`.
>
> **(c) No efficient distinguisher.** No adversary running in time `T` distinguishes `BS` from a uniformly random function `(F_p)² → (F_p)²` with advantage greater than `ε_prf(T)`.

Parts (a) and (b) are **statistical** and can be measured or bounded directly (see §6). Part (c) is the genuinely PRF-flavoured assumption and is the part that cannot be reduced to a measurement — it is where the residual gap lives.

---

## 4. The conditional theorem

> **Claim (conditional).** If BS satisfies the BS-PRF assumption with parameters `(δ_d, δ_c, ε_prf)`, then the r-round Feistel-BS step is `(q, T, ε_total)`-indistinguishable from a random permutation of `(F_p)⁴`, where for `r = 4`:
>
> `ε_total ≤ c · q² · max(δ_d, δ_c) + r · ε_prf(T)`
>
> for a small absolute constant `c`, and `q` the number of adaptive queries (CCA, i.e. both directions).

**Proof shape (not a full proof — the structure a real proof would follow).**

1. Replace the deterministic BS in each round by an idealised random function `f_i`, one hybrid at a time. Each replacement changes the adversary's advantage by at most `ε_prf(T)` by assumption (c). After `r` hybrids, the advantage has moved by at most `r · ε_prf(T)`.

2. In the fully-idealised system (r independent random functions), apply the standard Luby–Rackoff/Patarin bound: for `r = 4`, the r-round Feistel network is a strong PRP up to `O(2^{n/2})` queries, with the collision/differential terms controlled by `δ_d, δ_c` (which for a truly random function are `≈ 1/|F_p|²`, recovering the ideal bound).

3. Combine: the deterministic-to-ideal gap `r · ε_prf(T)` plus the ideal Feistel bound `c · q² · max(δ_d, δ_c)` gives the stated `ε_total`.

**What this buys.** The whole security question for Step 2 is now reduced to the three parameters of one small object, BS on `(F_p)²`. Two of them (δ_d, δ_c) are measurable. The construction's Step-2 security is *exactly as good as* BS's PRF quality, no better and no worse, and that is now the single thing to study.

**What this does not buy.** Assumption (c) — that BS has negligible distinguishing advantage from a random function — is not proved and is not, on its own, measurable (you cannot rule out *all* efficient distinguishers by experiment). This is the irreducible core of Open Problem 1. It is exactly the kind of assumption a human cryptographer should be asked to scrutinise.

---

## 5. What the literature says about Feistel with non-ideal round functions

This is not a new worry, and the results are a mix of encouraging and cautionary. A reviewer should weigh all of them.

- **Patarin (2004, "Security of Random Feistel Schemes with 5 or More Rounds").** Sharper bounds and shows that more rounds buy security against stronger attacks. Relevant because it suggests the 3→4→5 round margin is meaningful, and that if BS is only *approximately* good, adding rounds is the standard remedy.

- **Maurer, Pietrzak, Renner (2007, "Indistinguishability Amplification").** Framework for how composing/iterating imperfect components amplifies indistinguishability. Directly relevant to "iterating a deterministic chaotic map to approximate a random function." This is the framework Copilot gestured at and it is the right one; it also makes clear that amplification has limits and conditions.

- **Naor, Reingold (1999, "On the Construction of Pseudorandom Permutations: Luby–Rackoff Revisited").** Shows the outer rounds can be replaced by weaker (pairwise-independent) functions without losing security, if the inner rounds are strong. Suggests a *hybrid* design might be provably safe even if BS alone is not ideal — potentially a design improvement worth exploring.

- **Cautionary: Feistel networks with public/structured round functions.** There is a body of work (e.g. on known-key and chosen-key distinguishers for block ciphers, and on Feistel schemes whose round functions have low algebraic degree) showing that when the round function is public and structured, distinguishers can appear that do not exist for random functions. BS is low-degree (degree 2 per application). This is the direction from which an attack, if one exists, is most likely to come, and it should be the focus of adversarial effort.

The honest reading of the literature: iterating a deterministic, low-degree, public map inside a Feistel network is *plausibly* fine with enough rounds, is supported by amplification results, but is *not* guaranteed by any theorem, and low algebraic degree is a specific, known risk factor. This is why the memo's claim is conditional and why the round count was raised to 4.

---

## 6. What we can measure about the BS-PRF parameters (and what we cannot)

**Measurable now (δ_d, differential):** Estimate `δ_d` by the differential experiments already in the cryptanalysis battery, applied to *BS in isolation* rather than the full permutation. Report the max observed differential probability over many input differences. This gives an *upper-bound estimate* of δ_d within experimental resolution — with the same expiration-date caveat as any measurement, but now attached to a single small function where much larger experiments are feasible.

**Measurable now (δ_c, near-uniformity):** Estimate the statistical distance of `BS(u)` from uniform, and the collision rate over `q` chosen inputs, directly. BS on `(F_p)²` is cheap enough that `q` up to ~2³⁰ is feasible on a workstation, far beyond what is feasible for the full hash.

**Partially analysable (δ_d, analytic):** Because BS is piecewise-quadratic (four sign regions, each a fixed quadratic map), `δ_d` may be *bounded analytically* using the structure of quadratic maps over `F_p` — this is the "derive, don't measure" path Copilot correctly recommends, and it is realistic *for δ_d specifically* because the per-region map is simple. This is a concrete, tractable next computation (§8).

**Not measurable (ε_prf, assumption (c)):** No experiment rules out all efficient distinguishers. This parameter can only be bounded by proof or eroded by a specific distinguisher being found. It is the true open problem. The most valuable external contribution would be either (i) an argument bounding ε_prf using the low-degree structure, or (ii) an explicit distinguisher exploiting that structure.

---

## 7. The round-count decision (3 → 4)

The current design runs `r = 4` Feistel rounds, not the genus-suggested 3. The rationale, in light of the above:

- The 3-round Luby–Rackoff result is CPA-only; the 4-round result is CCA (strong PRP). A sponge permutation should be reasoned about in both directions, so CCA is the honest target.
- If BS falls short of ideal (ε_prf not negligible, or δ_d larger than 1/p²), the amplification and Patarin results indicate that *additional rounds are the standard compensation*. The 4th round is the cheap hedge.
- **Measured cost (this repo's benchmark):** the 4th round adds ~26% to the isolated Feistel step, which dilutes to a smaller fraction of the whole permutation (Feistel is one of four steps). For a primitive already ~450× reliant on its Rust core for throughput, this cost is immaterial.
- **Measured security-neutrality:** single-bit avalanche of the Feistel step is identical at 3 and 4 rounds (mean 122.0 vs 122.2 out of 244, i.e. both at the ideal ~50%), and bijectivity + round-trip inversion hold at 4 rounds. The extra round does not harm diffusion and (per Patarin) can only help against stronger attacks.

If a future proof establishes 3-round Feistel-BS is CCA-secure, the design can revert to 3 for the genus aesthetic. Until then, 4 is the defensible floor.

---

## 8. Concrete next steps (for the author and for a reviewer)

**For the author (tractable, weeks):**

1. **Measure δ_d and δ_c for BS in isolation** at large query counts (2²⁰–2³⁰). Publish the code and the numbers. This is the single-component analog of the full-hash battery and is far more conclusive because the object is small.

2. **Attempt an analytic bound on δ_d** using the four-region piecewise-quadratic structure of BS. Each region is a fixed quadratic map `F_p² → F_p²`; the differential probability of a quadratic map over `F_p` is bounded by its structure (related to the number of solutions of the derivative equation, which for a quadratic is a linear system). If this yields `δ_d ≤ k/p` for a small constant `k`, that is a *derived* bound that does not expire — exactly the Copilot goal, and realistic here.

3. **Explore the Naor–Reingold hybrid.** If BS alone cannot be shown ideal, replacing the first and last Feistel rounds with a provably pairwise-independent function (cheap, e.g. an affine map with good constants) while keeping BS in the middle rounds may yield a *provable* conditional security with a weaker assumption on BS. This is a potential design improvement, not just an analysis.

**For an independent reviewer (the ask):**

The narrow, bounded question to put to a cryptographer — not "is MonsterHash secure?" but:

> "Here is a 4-round Feistel network whose round function is a fixed, public, piecewise-quadratic map (Burning Ship) over `(F_p)²`. We reduce the step's strong-PRP security to a stated PRF-quality assumption on that map (§3). Two of the three assumption parameters are measurable and bounded; the third (efficient-distinguisher advantage) is not. **Given the low algebraic degree of the round function, do you see a distinguisher that would refute the assumption, or a reason the reduction is unsound?**"

That is a question a symmetric cryptographer can engage with in bounded time, and the answer — either direction — is a real result.

---

## 9. Honest summary

- The Feistel-BS step is unconditionally a bijection. ✔ (proved, structural)
- Its **pseudorandomness** reduces cleanly to a stated PRF-quality assumption on BS (§3–§4). ✔ (conditional reduction, proof-shape given, needs formalisation)
- Two of the three assumption parameters (δ_d, δ_c) are measurable, and δ_d is plausibly *derivable* from BS's quadratic structure. ◑ (tractable work remaining)
- The third parameter (no efficient distinguisher, given low degree) is **not** settled and is the true content of Open Problem 1. �’✗ (open; needs a human cryptographer or a found distinguisher)
- The round count was raised 3 → 4 as the standard hedge against a non-ideal round function, at measured cost ~26% of one of four steps. ✔ (done, benchmarked)

This memo does not claim MonsterHash is secure. It claims that the hardest open question about Step 2 has been reduced to a single, small, studiable object, with two-thirds of the relevant properties measurable and the residual third stated precisely enough to attack. That is the honest distance from "empirical" toward "credible" — not the whole distance, but a real and reviewable step of it.

---

*References for the reviewer:*
- *M. Luby, C. Rackoff. "How to Construct Pseudorandom Permutations from Pseudorandom Functions." SIAM J. Comput. 17(2), 1988.*
- *J. Patarin. "Security of Random Feistel Schemes with 5 or More Rounds." CRYPTO 2004.*
- *M. Naor, O. Reingold. "On the Construction of Pseudorandom Permutations: Luby–Rackoff Revisited." J. Cryptology 12, 1999.*
- *U. Maurer, K. Pietrzak, R. Renner. "Indistinguishability Amplification." CRYPTO 2007.*
