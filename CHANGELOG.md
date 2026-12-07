# Changelog

All notable changes to MonsterHash. This project is a **research** hash function;
version numbers track the *construction*, and a construction change means the
digests change.

## How to tell which version you have

Hash the empty string at 256 bits. Filenames lie; digests don't.

| Version | `H("")` at 256 bits |
|---|---|
| **v1.0** | `51d7d288795df9bd4649a3204ef7942165c8946538bdb68ceecdd84685dada42` |
| v0.8 | `67d291f5d94942077c4f24adf74e437e5f2fd0dd22d2e5f2a4178075e9b54b6f` |
| v0.7 | `c82be06f71620cb77a1e45895216b1b330f84fafe5c2d236fcca118958806c0d` |

MonsterHash-521 is a separate function, not a version: `H("")` is
`b2784f01137509fa…` with its 64-byte digest and `91b9ff9d04b36998…` with the
32-byte option.

---

## [1.0.0] — unreleased (draft spec of 3 December 2026)

### ⚠️ Breaking: a new construction, every digest changed

MonsterHash v1.0 is a **true sponge** over the prime field 𝔽ₚ, p = 2¹²⁷ − 1:

- one fixed permutation: 16 rounds of v0.8's round with 127-bit words, under 16
  fixed round keys (v0.8's round constants with the message block set to 0);
- rate 2 words (30 message bytes per block), capacity 2 words (254 bits), added
  into by addition mod p, never XOR;
- padding: one `0x01` byte, then zero bytes to a multiple of 30;
- a 32-byte digest (the rate words, 16 bytes each, little-endian; bits 127 and
  255 are always 0); generic security about 2¹²⁷.

The spec, the Lean proofs (bijection, padding, trail bounds) and the round-count
experiments will be published in [monsterhash-LEAN](https://github.com/Kaizoku-Ronin/monsterhash-LEAN). v1.0 is **not** compatible
with v0.8; v0.8 stays available unchanged for data already hashed with it.

### Added: MonsterHash-521 (monstercore 0.7.0; draft spec of 7 December 2026)

The high-security tier: v1.0's construction over 2⁵²¹ − 1, the field of NIST
P-521. Everything not listed here is as in v1.0.

- 29 rounds under 29 fixed keys derived as v1.0's (the first 16 have v1.0's
  matrices), with rotation amounts of 5 to 516 bits;
- rate 2 words (130 message bytes per block, 65 per word), capacity 2 words
  (1042 bits); padding to a multiple of 130 bytes;
- a 64-byte digest, or 32 bytes as an option: the low half-length bytes of `a`,
  then of `b`. The length sits in the capacity of the initial state, with the
  tag `MonsterHash-521`, so the two lengths give unrelated digests;
- claim 2²⁵⁶ against collisions, preimages and second preimages (2¹²⁸ with the
  32-byte digest). The Lean theorems hold at 2⁵²¹ − 1; the round count comes from
  v1.0's rule applied to a 2²⁵⁶ target.

v1.0's digests and modes are unchanged.

- `rust/src/v521.rs`: the tier on nine 64-bit limbs, branch-free, zeroized on
  drop, with a streaming hasher; tests for every vector, the inverse permutation,
  field arithmetic, rotations and streaming. C ABI `monstercore_hash_521`.
- `python/mtft/monster_hash_521.py`, the reference; `python/tests/reference_521.json`,
  its vectors; `python/verify_521.py`, the native-vs-reference check (also in CI).
- `monstercore.monster_hash_521(data, digest_bytes)` in the Python bridge.

### Added: the v1.0 modes (monstercore 0.6.0; proposal of 4 December 2026)

Four modes on the same permutation, each with its own tag and output length in the
capacity, so they are separated from each other and from the hash:

| Mode | Tag | Absorbs | Output |
|---|---|---|---|
| XOF | `MonsterXOF-1.0` | enc(S) ‖ M | any length, every bit used |
| MAC | `MonsterMAC-1.0` | keyblock(K) ‖ enc(S) ‖ M | tag of any length |
| KDF | `MonsterKDF-1.0` | keyblock(K) ‖ enc(S) ‖ enc(salt) ‖ info | key material |
| Stream | `MonsterSTR-1.0` | keyblock(K) ‖ enc(S) ‖ enc(nonce) | unbounded keystream |

They squeeze 30 bytes per permutation call (the low 15 bytes of each rate word),
so no output bit is fixed: unlike the 32-byte hash, whose bits 127 and 255 are 0.
**MonsterAEAD-1.0** is encrypt-then-MAC from them, wire format nonce (16) ‖
ciphertext ‖ tag (32). Keys must be at least 16 bytes (use 32); a nonce must
never repeat under one key. The 32-byte hash is unchanged.

- `rust/src/modes.rs`: the modes and the AEAD recipe, branch-free, zeroized on
  drop; C ABI `monstercore_xof`, `monstercore_mac`, `monstercore_kdf`,
  `monstercore_stream_xor`, `monstercore_aead_encrypt`, `monstercore_aead_decrypt`.
- `python/mtft/monster_hash_modes.py`, the reference; `python/tests/reference_modes.json`,
  its vectors; `python/verify_modes.py`, the native-vs-reference check (also in CI).
- In the Python bridge: `xof`, `mac`, `kdf`, `stream_xor`, `aead_encrypt`,
  `aead_decrypt`, and `monster_hash_v10(data, output_bits)`: 256 gives the hash,
  any other multiple of 8 the XOF at that length.

### Added: v1.0 (monstercore 0.5.0)
- `rust/src/v10.rs` (monstercore 0.5.0): v1.0, branch-free, with a streaming
  hasher; C ABI `monstercore_hash_v10`; tests for every vector, the inverse
  permutation, field arithmetic and streaming.
- `python/mtft/monster_hash_v10.py`, the reference; `python/tests/reference_v10.json`,
  its vectors; `python/verify_v10.py`, the native-vs-reference check (also in CI).
- `monstercore.monster_hash_v10` in the Python bridge.

### Fixed
- `python/monstercore.py` checked the native core against a stale "abc"
  digest (`cbe66f47…`, not v0.8's `115d281b…`), so it silently fell back to
  pure Python. It now checks v0.8 and v1.0 separately against their reference
  vectors, and finds the library in `rust/target/release`.

---

## [0.8.0] — 2026-07-15

### ⚠️ Breaking: every digest changed

The Feistel-BS round count was raised **3 → 4**. That single change alters the
output for **every input**. v0.8 is **not** compatible with v0.7:

- Any v0.7 digest you have stored is not reproducible under v0.8.
- `python/tests/reference_v07.json` is void and has been replaced by
  `reference_v08.json` (all 18 vectors regenerated).
- Anything that pinned a v0.7 digest must be re-pinned.

There is no migration path and none is intended — v0.7 was public for four days
and this is a research primitive that nobody should yet be protecting anything
of value with. If you pulled v0.7, discard its vectors.

### Why 4 rounds

Luby–Rackoff gives CPA security at 3 Feistel rounds and CCA (strong-PRP) security
at 4 — but only for *random* round functions. The Burning Ship fold is fixed,
public and deterministic, so the theorem does not directly apply. A sponge
permutation must be reasoned about in both directions, so the CCA-strength
4-round variant is the honest floor, and an extra round is the standard hedge
when the round function falls short of ideal.

Measured: the 4th round costs **~26%** of the isolated Feistel step (one of four
steps in the permutation), which dilutes to **~18% end-to-end** on the Rust core
(4.72 → 3.87 MB/s, 3-round vs 4-round built and measured back-to-back on one
machine). Single-bit avalanche is unchanged (mean 122.0 vs 122.2 of 244 — both at
the ideal ~50%). Bijectivity and round-trip inversion hold at 4 rounds. The genus-3 aesthetic was sacrificed for the security margin; if a
future proof establishes 3-round Feistel-BS is CCA-secure, this can revert.

Full rationale: `cryptanalysis/FEISTEL_BS_SECURITY_MEMO.md` §7.

### Added

- `cryptanalysis/FEISTEL_BS_SECURITY_MEMO.md` — states the **BS-PRF assumption**
  and reduces Step-2 strong-PRP security to it. Explicitly *conditional*: it does
  not claim the construction is secure, it makes the open question precise and
  falsifiable.
- `cryptanalysis/CROSS_MIX_CONTAINMENT_MEMO.md` — conditional containment bound
  (`≤ δ_d + 1/p`) for the deterministic `cross_mix_v07` differentials, and a
  correction of an earlier reviewer's unsound *unconditional* argument.
- `python/mtft/monster_hash_v08_patch.py` — standalone, runnable statement of the
  patched primitives.
- `python/benchmark_feistel_rounds.py` — the 3-vs-4 round cost/diffusion evidence.

### Changed

- `python/mtft/monster_hash_v08.py` replaces `monster_hash_v07.py`; class
  `MonsterHashV07` → `MonsterHashV08`.
- `rust/src/lib.rs` — Feistel loop `0..3` → `0..4`, keeping the Rust core
  bit-exact to the Python reference.
- Crate `monstercore` 0.3.0 → **0.4.0**.
- `CONTRIBUTING.md` — Open Problems 1 and 3 rewritten: both now reduce to the
  differential/PRF quality of the Burning Ship fold, `δ_d`.

### Fixed

- `monstercore_version()` returned `0x0003_0000`, which the decoder in
  `monstercore.py` reads as **"3.0.0"** rather than the crate's `0.3.0`. Now
  `0x0000_0400`, correctly decoding as `0.4.0`.
- The vector regeneration in the reference module wrote `reference_v07.json` next
  to itself in `mtft/`, where `verify.py` never looks (it reads `tests/`). It now
  writes to `../tests/reference_v08.json`, so the documented command in
  `CONTRIBUTING.md` actually refreshes the file CI checks.

### Still open

4 rounds is a hedge, not a proof. The central question — whether BS's low
algebraic degree admits a distinguisher that refutes the BS-PRF assumption — is
unresolved and is the contribution we most want. See `CONTRIBUTING.md`.

---

## [0.7.0] — 2026-07-11

Closes the three v0.6 findings from the April 2026 cryptanalysis:

- **F1** — BS fold is not a bijection near `p/2`. Fixed by wrapping BS in a
  Feistel network (3 rounds at the time), which is a permutation regardless of
  whether the round function is injective.
- **F2** — the `(a, c)` channel of cross-mix was purely linear over `F_p`. Fixed
  by cross-feeding `b` and `d` with Wieferich-prime multipliers.
- **F3** — round keys were attacker-controllable via `key = RC ⊕ r·φ ⊕ B`. Fixed
  by hashing the message block into the round key through a BS-based mixer.

Verified in `cryptanalysis/02_patch_assessment_v07.md`. Added the bit-exact Rust
port (MonsterCore 0.3.0).

---

## [0.6.0]

SL(2,ℤ) sponge over X₀(143) with Burning Ship nonlinearity; fixed the predecessor
ArithmeticHash avalanche problem (6.8% → 49.95%). Published in the `mtft` package
as `monster_hash.py`. Three weaknesses later found and documented in
`cryptanalysis/01_findings_v06.md` — **do not use v0.6.**
