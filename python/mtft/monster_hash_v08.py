"""
MonsterHash v0.8 — complete reference digest.

v0.8 = v0.7 with the Feistel-BS round count raised 3 -> 4. Nothing else changed.
That single change alters EVERY digest: v0.8 is not compatible with v0.7.

Why 4 rounds: Luby-Rackoff gives CPA security at 3 rounds and CCA (strong-PRP)
security at 4, and BS is a fixed, public, deterministic round function rather
than the random one the theorem assumes. A sponge permutation must be reasoned
about in both directions, so 4 is the honest floor. The extra round costs ~26%
of the isolated Feistel step (one of four steps) and leaves avalanche unchanged.
See cryptanalysis/FEISTEL_BS_SECURITY_MEMO.md (section 7) for the full rationale.

Composition (inherited from v0.7, which reused the v0.6 skeleton):

    - _init_state, _pad_and_block : identical to v0.6
    - absorb  : v0.6 injection, round key = derive_round_key_v07(rc, r, block)
    - squeeze : v0.6 structure, round permutation = permute_v07

Component functions keep their _v07 names because they are unchanged from v0.7;
only the Feistel round count differs, and that is what makes this v0.8.

This file is the BIT-EXACT reference for the Rust port (monstercore 0.4.0).
Regenerate vectors:  cd python && python mtft/monster_hash_v08.py
"""
from __future__ import annotations
import math
import struct

_MODULUS = (1 << 61) - 1
_OUTPUT_MOD = (1 << 64) - 59
_HALF = _MODULUS // 2
_GOLDEN = 0x9E3779B97F4A7C15

_S = (0, -1, 1, 0)
_T = (1, 1, 0, 1)
_I = (1, 0, 0, 1)

_STRUCTURAL = [143, 168, 196883, 1093, 3511, 78, 744]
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
for _i, _jc in enumerate(_J_COEFFS):
    _w = _compute_weight(_i + 2)
    _wi = int(_w * 2 ** 48) & 0xFFFFFFFFFFFFFFFF
    _ROUND_CONSTANTS.append(_jc ^ _wi)


def _mat_mul(A, B):
    a1, b1, c1, d1 = A
    a2, b2, c2, d2 = B
    return (a1 * a2 + b1 * c2, a1 * b2 + b1 * d2,
            c1 * a2 + d1 * c2, c1 * b2 + d1 * d2)


def _mat_mod(M, mod):
    return (M[0] % mod, M[1] % mod, M[2] % mod, M[3] % mod)


def _s_power(n):
    n %= 4
    if n == 0: return _I
    if n == 1: return _S
    if n == 2: return (-1, 0, 0, -1)
    return (0, 1, -1, 0)


def _t_power(n):
    return (1, n, 0, 1)


def bs_fold(x, y, mod=_MODULUS):
    ax = abs(x % mod - mod // 2)
    ay = abs(y % mod - mod // 2)
    return (ax * ax - ay * ay + x) % mod, (2 * ax * ay + y) % mod


# ── v0.7 patched pieces ──────────────────────────────────────────────────
def feistel_bs_step(a, b, c, d, mod=_MODULUS):
    L = (a, b)
    R = (c, d)
    for _ in range(4):
        Tx, Ty = bs_fold(R[0], R[1], mod)
        new_R = ((L[0] + Tx) % mod, (L[1] + Ty) % mod)
        L, R = R, new_R
    return (L[0], L[1], R[0], R[1])


def cross_mix_v07(a, b, c, d, mod=_MODULUS):
    delta_x, delta_y = bs_fold(b, d, mod)
    a_new = (a + c * 196883 + delta_x) % mod
    b_new = (b ^ ((d * 744) % mod)) % mod
    c_new = (c + a_new * 143 + delta_y) % mod
    d_new = (d ^ ((b_new * 168) % mod)) % mod
    return a_new, b_new, c_new, d_new


def derive_round_key_v07(rc, r, block, mod=_MODULUS):
    hi = (block >> 32) & 0xFFFFFFFF
    lo = block & 0xFFFFFFFF
    x = (hi + _HALF) % mod
    y = (lo + _HALF) % mod
    mx, my = bs_fold(x, y, mod)
    mix = ((mx ^ my) * _GOLDEN) & 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF
    mix &= 0xFFFFFFFFFFFFFFFF
    return (rc ^ (r * _GOLDEN) ^ mix) & 0xFFFFFFFFFFFFFFFF


def permute_v07(state, round_key, mod=_MODULUS):
    a, b, c, d = state
    s_exp = (round_key & 0x3) + 1
    t_exp = ((round_key >> 2) & 0xFFFF) + 1
    action = _mat_mul(_s_power(s_exp), _t_power(t_exp))
    state = _mat_mod(_mat_mul(state, action), mod)
    a, b, c, d = state
    a, b, c, d = feistel_bs_step(a, b, c, d, mod)
    a, b, c, d = cross_mix_v07(a, b, c, d, mod)
    shift = (round_key >> 18) % 53 + 5
    a = ((a << shift) | (a >> (61 - shift))) & ((1 << 61) - 1)
    d = ((d << (61 - shift)) | (d >> shift)) & ((1 << 61) - 1)
    return (a % mod, b % mod, c % mod, d % mod)


# ── full sponge (v0.6 skeleton, v0.7 rounds) ─────────────────────────────
class MonsterHashV08:
    ROUNDS = 13

    def __init__(self, output_bits: int = 256):
        if output_bits not in (256, 512):
            raise ValueError("output_bits must be 256 or 512")
        self.output_bits = output_bits
        self._output_words = output_bits // 64

    def _init_state(self):
        return _mat_mod(_mat_mul(_S, _T), _MODULUS)

    def _absorb(self, state, block):
        hi = (block >> 32) & 0xFFFFFFFF
        lo = block & 0xFFFFFFFF
        a, b, c, d = state
        a = (a ^ (hi * 2654435761)) % _MODULUS
        b = (b ^ (lo * 2246822519)) % _MODULUS
        c = (c ^ (hi * 3266489917)) % _MODULUS
        d = (d ^ (lo * 668265263)) % _MODULUS
        state = (a, b, c, d)
        for r in range(self.ROUNDS):
            rc = _ROUND_CONSTANTS[r % len(_ROUND_CONSTANTS)]
            key = derive_round_key_v07(rc, r, block)
            state = permute_v07(state, key)
        return state

    def _squeeze(self, state):
        out = []
        n = len(_STRUCTURAL)
        for i in range(self._output_words):
            k1 = _STRUCTURAL[i % n] ^ (i * 0xDEADBEEF)
            k2 = _STRUCTURAL[(i + 3) % n] ^ ((i + 1) * 0xCAFEBABE)
            state = permute_v07(state, k1)
            state = permute_v07(state, k2)
            a, b, c, d = state
            out.append(((a ^ b) * 196883 + (c ^ d)) % _OUTPUT_MOD & 0xFFFFFFFFFFFFFFFF)
        return out

    def _pad_and_block(self, data: bytes):
        msg_len = len(data)
        p = bytearray(data)
        p.append(0x80)
        while (len(p) + 8) % 8 != 0:
            p.append(0x00)
        p.extend(msg_len.to_bytes(8, "big"))
        return [int.from_bytes(p[i:i + 8], "big") for i in range(0, len(p), 8)]

    def digest(self, data: bytes) -> int:
        state = self._init_state()
        for block in self._pad_and_block(data):
            state = self._absorb(state, block)
        state = self._absorb(state, self.output_bits)
        words = self._squeeze(state)
        result = 0
        for w in words:
            result = (result << 64) | (w & 0xFFFFFFFFFFFFFFFF)
        return result & ((1 << self.output_bits) - 1)

    def hexdigest(self, data: bytes) -> str:
        return format(self.digest(data), f"0{self.output_bits // 4}x")


if __name__ == "__main__":
    import json, os, random
    rc = [format(x, "#018x") for x in _ROUND_CONSTANTS]
    cases = {
        "empty": b"", "a": b"a", "abc": b"abc",
        "block8": b"12345678", "block9": b"123456789",
        "msg": b"Modular Time Field Theory - MonsterCoin whitepaper test",
        "zeros64": bytes(64), "seq200": bytes(range(256))[:200],
    }
    vectors = []
    for name, data in cases.items():
        for ob in (256, 512):
            vectors.append({"name": name, "ob": ob, "inhex": data.hex(),
                            "out": MonsterHashV08(ob).hexdigest(data)})
    buf = bytes((i * 167 + 13) & 0xFF for i in range(4096))
    for ob in (256, 512):
        vectors.append({"name": "buf4k", "ob": ob, "inhex": buf.hex(),
                        "out": MonsterHashV08(ob).hexdigest(buf)})
    json.dump({"round_constants": rc, "vectors": vectors},
              open(os.path.join(os.path.dirname(__file__), "..", "tests", "reference_v08.json"), "w"), indent=0)
    print("round constants:", len(rc))
    print("vectors:", len(vectors))
    print("empty/256:", vectors[0]["out"])
    print("abc/256  :", [v["out"] for v in vectors if v["name"] == "abc" and v["ob"] == 256][0])
