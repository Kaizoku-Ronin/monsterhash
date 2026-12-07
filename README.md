# MonsterHash

An experimental cryptographic hash function built on the arithmetic of the
modular curve X₀(143) — an SL(2,ℤ) sponge whose round constants are derived
from Monstrous Moonshine (the j-function, the Monster group, Wieferich primes,
and the Burning Ship fractal). This repository holds the **hash primitive
only**: a Python reference implementation, a bit-exact Rust port (MonsterCore),
the full cryptanalysis trail, and test vectors.

The wider stack — MonsterShield (crypto suite), MoonBeam (messenger), and
MonsterChain (blockchain) — depends on this and lives in separate repositories.

---

## ⚠️ Security status: experimental, not yet independently audited

MonsterHash is a **research** hash function. Read this before relying on it:

- **v0.6** had three confirmed weaknesses: a non-bijective permutation near
  `p/2`, a linear `(a,c)` channel, and attacker-controllable round keys.
  These are documented, not hidden — see `cryptanalysis/`.
- **v0.7** closes all three (Feistel-BS wrapper, nonlinear cross-mix, round-key
  mixer), verified in `cryptanalysis/02_patch_assessment_v07.md`.
- **v1.0 (draft spec, 3 December 2026)** is a true sponge over 2¹²⁷ − 1: one
  fixed 16-round permutation, a 254-bit capacity, a 32-byte digest, about 2¹²⁷
  generic security. Its permutation has machine-checked bounds in Lean, to be
  published in [monsterhash-LEAN](https://github.com/Kaizoku-Ronin/monsterhash-LEAN), and its round count comes from algebraic-attack experiments. It is in `rust/src/v10.rs` and `python/mtft/monster_hash_v10.py`.
  **Every v1.0 digest differs from v0.8's;** v0.8 stays available for data
  already hashed with it.
- **MonsterHash-521 (draft spec, 7 December 2026)** is the high-security tier:
  v1.0's sponge over 2⁵²¹ − 1, the field of NIST P-521, with 29 rounds and a
  1042-bit capacity. Its digest is 64 bytes, or 32 bytes as an option; the two
  lengths give unrelated digests. It claims 2²⁵⁶ (2¹²⁸ with 32 bytes). The same
  Lean theorems hold at 2⁵²¹ − 1, and its 29 rounds come from v1.0's round-count
  rule applied to a 2²⁵⁶ target. It is in `rust/src/v521.rs` and
  `python/mtft/monster_hash_521.py`.
- **v0.8** raises the Feistel round count 3 → 4, buying the CCA
  (strong-PRP) Luby–Rackoff margin instead of the CPA-only one — the hedge
  against BS not being an ideal round function. **This changed every digest:
  v0.8 is not compatible with v0.7.** See `CHANGELOG.md`.
- The two 2026 memos in `cryptanalysis/` state the security argument
  *conditionally and honestly*: Step-2 pseudorandomness reduces to a stated
  **BS-PRF assumption** on the Burning Ship fold, and the cross-mix differentials
  are contained only up to BS's differential probability `δ_d`. Neither memo
  claims MonsterHash is secure.
- **Two reviews have looked at this. Two reviews are not a commons.** Until an
  independent party who does not share the original authors' assumptions has
  reviewed it, **MonsterHash should not be used to protect anything of value.**

If you are here to break it: thank you. See `CONTRIBUTING.md` — cryptanalysis is
the most valuable contribution this project can receive.

---

## Layout

```
monsterhash/
├── CHANGELOG.md                     # v1.0 and v0.8: each moved every digest
├── python/
│   ├── mtft/
│   │   ├── __init__.py
│   │   ├── monster_hash_v10.py      # reference implementation (v1.0, sponge over 2^127 - 1)
│   │   ├── monster_hash_521.py      # reference implementation (MonsterHash-521, over 2^521 - 1)
│   │   ├── monster_hash_modes.py    # reference for v1.0's XOF, MAC, KDF, stream and AEAD
│   │   ├── monster_hash_v08.py      # reference implementation (v0.8, 4-round Feistel-BS)
│   │   └── monster_hash_v08_patch.py# standalone statement of the patched primitives
│   ├── monstercore.py               # ctypes bridge to the Rust .so
│   ├── verify.py                    # bit-exactness harness (v0.8)
│   ├── verify_v10.py                # bit-exactness harness (v1.0)
│   ├── verify_modes.py              # bit-exactness harness (v1.0 modes)
│   ├── verify_521.py                # bit-exactness harness (MonsterHash-521)
│   ├── benchmark_feistel_rounds.py  # 3-vs-4 round cost + diffusion evidence
│   └── tests/
│       ├── reference_v10.json       # canonical test vectors (v1.0)
│       ├── reference_521.json       # canonical test vectors (MonsterHash-521, both lengths)
│       ├── reference_modes.json     # canonical test vectors (v1.0 modes)
│       └── reference_v08.json       # canonical test vectors (v0.8)
├── rust/
│   ├── Cargo.toml                   # monstercore 0.7.0
│   ├── monstercore.h                # C ABI header
│   └── src/
│       ├── lib.rs                   # MonsterCore — v0.8 and the C ABI
│       ├── v10.rs                   # MonsterHash v1.0, branch-free, with its tests
│       ├── v521.rs                  # MonsterHash-521, branch-free, with its tests
│       ├── modes.rs                 # v1.0's XOF, MAC, KDF, stream and AEAD, with tests
│       └── round_constants.rs
├── cryptanalysis/
│   ├── 01_findings_v06.md           # "The Definitive Break" (v0.6)
│   ├── 02_patch_assessment_v07.md   # v0.7 patch verification
│   ├── FEISTEL_BS_SECURITY_MEMO.md  # BS-PRF assumption + conditional reduction; the 3→4 decision
│   ├── CROSS_MIX_CONTAINMENT_MEMO.md# conditional containment bound (≤ δ_d + 1/p)
│   └── REMEDIATION_REPORT.md
└── .github/workflows/ci.yml
```

## MonsterCore (Rust port)

The reason this matters for real deployment: pure-Python MonsterHash runs at
~14 KB/s — far too slow for a $40 Android phone. MonsterCore is a bit-exact
native port (~450× faster) with memory zeroization via `zeroize`. Bit-exactness
is a hard invariant — the Rust core and the Python reference produce identical
bytes for every input, enforced by `verify.py` in CI.

```bash
# Build the native library
cd rust && cargo build --release && cargo test --release

# Verify bit-exactness against the Python reference
cd ../python && python verify.py      # v0.8: 18/18 vectors, 1000/1000 random, 80/80 padding
python verify_v10.py                  # v1.0: 9/9 vectors, 2000/2000 random
python verify_modes.py                # v1.0 modes: 32/32 vectors, 1500/1500 random
python verify_521.py                  # MonsterHash-521: 18/18 vectors, 2000/2000 random
```

MonsterHash-521 from Rust: `monstercore::v521::hash(data)` (64 bytes),
`monstercore::v521::hash32(data)` (32 bytes) or the streaming
`monstercore::v521::MonsterHash521`; from C: `monstercore_hash_521(data, len,
digest_len, out)` with `digest_len` 64 or 32; from Python:
`monstercore.monster_hash_521(data, digest_bytes=64)`. Its arithmetic works on
nine 64-bit limbs with no data-dependent branches. On one x86-64 core it hashes
about 3 MB/s, against about 11 MB/s for v1.0.

v1.0 from Rust: `monstercore::v10::hash(data)` or the streaming
`monstercore::v10::MonsterHashV10`; from C: `monstercore_hash_v10`; from
Python: `monstercore.monster_hash_v10(data)`. Its arithmetic has no
data-dependent branches, so its running time should not depend on the data;
check the compiled code on each target before hashing secrets. On one x86-64 core it hashes
about 10 MB/s, nearly twice v0.8's speed.

v1.0's modes (`monstercore::modes`, monstercore 0.6.0) run the same permutation as
a sponge with their own tags: `xof`, `mac` (and the reusable `Mac`), `kdf`,
`stream_xor` and the `stream_reader` keystream, and the MonsterAEAD-1.0 recipe
`aead_encrypt` / `aead_decrypt` (nonce 16 bytes, tag 32). Unlike the 32-byte
hash, their outputs have no fixed bits, so use them for keys, keystreams and any
output that needs every bit. From C: `monstercore_xof`, `monstercore_mac`,
`monstercore_kdf`, `monstercore_stream_xor`, `monstercore_aead_encrypt`,
`monstercore_aead_decrypt`; from Python: `monstercore.xof`, `mac`, `kdf`,
`stream_xor`, `aead_encrypt`, `aead_decrypt`. Keys must be at least 16 bytes (use
32), and a nonce must never repeat under one key.

### Cross-compiling for Android (Tier-A deployment)

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo build --release --target aarch64-linux-android
```

## License

MIT © 2026 Roger Tano — MTFT Research Program
