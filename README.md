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
- **Two reviews have looked at this. Two reviews are not a commons.** Until an
  independent party who does not share the original authors' assumptions has
  reviewed it, **MonsterHash should not be used to protect anything of value.**

If you are here to break it: thank you. See `CONTRIBUTING.md` — cryptanalysis is
the most valuable contribution this project can receive.

---

## Layout

```
monsterhash/
├── python/
│   ├── mtft/
│   │   ├── __init__.py
│   │   └── monster_hash_v07.py    # reference implementation (v0.7, Feistel-BS)
│   ├── monstercore.py             # ctypes bridge to the Rust .so
│   ├── verify.py                  # bit-exactness harness
│   └── tests/
│       └── reference_v07.json     # canonical test vectors
├── rust/
│   ├── Cargo.toml
│   ├── monstercore.h              # C ABI header
│   └── src/
│       ├── lib.rs                 # MonsterCore — fast, bit-exact port
│       └── round_constants.rs
├── cryptanalysis/
│   ├── 01_findings_v06.md         # "The Definitive Break" (v0.6)
│   ├── 02_patch_assessment_v07.md # v0.7 patch verification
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
cd ../python && python verify.py      # 18/18 vectors, 1000/1000 random, 80/80 padding
```

### Cross-compiling for Android (Tier-A deployment)

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo build --release --target aarch64-linux-android
```

## License

MIT © 2026 Roger Tano — MTFT Research Program
