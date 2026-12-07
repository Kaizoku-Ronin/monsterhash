"""MonsterHash-521: reference implementation of the high-security tier (draft of 7 December 2026).

The same construction as MonsterHash v1.0, over the larger prime field F_p, p = 2^521 - 1.

* State: four field elements (a, b, c, d), read as the matrix [[a, b], [c, d]].
* Rate: (a, b).  Capacity: (c, d), 1042 bits.  The message never touches c or d.
* Permutation: R = 29 rounds of v0.8's round, carried to 521-bit words, under 29 fixed round
  keys derived from v0.8's public round constants exactly as in v1.0.  29 rounds is v1.0's
  round-count rule applied to a 2^256 target (monsterhash-LEAN,
  experiments/round_count/e6_tier521.py).
* Message: padded with one 0x01 byte and zero bytes to a multiple of 130 bytes; every 65 bytes
  form one field element (little-endian, so below 2^520); each 130-byte block is added mod p
  into (a, b), then the permutation runs.
* Digest: L = 64 bytes by default, or L = 32 as an option.  It is the low L/2 bytes of a
  followed by the low L/2 bytes of b, little-endian, after the last permutation call.  L sits
  in the capacity of the initial state, so the two lengths give unrelated digests.

Run this file to check the reference against itself (inverse permutation, key validity,
rotation = multiplication) and to print the test vectors as JSON.
"""

import json
import random
import sys

P = (1 << 521) - 1          # the field modulus, a Mersenne prime (the field of NIST P-521)
M = P // 2                  # the fold's centre m = (p - 1) / 2 = 2^520 - 1
W = 521                     # word size in bits
R = 29                      # rounds per permutation call (v1.0's rule at a 2^256 target)
WORD_BYTES = 65             # message bytes per rate word: 520 bits, below p
RATE_BYTES = 2 * WORD_BYTES # message bytes per block
DIGEST_BYTES = 64           # the default digest length
DIGEST_LENGTHS = (32, 64)   # the two digest lengths the tier defines
TAG = b"MonsterHash-521"    # 15 bytes, the domain tag in the capacity

# v0.8's round constants (python/tests/reference_v08.json, "round_constants"), as in v1.0
RC = [0x58b90bfbea0f, 0x5dbf8d3bf104, 0xb17216b029cf, 0x52670afbef35, 0x102efd570b3f8,
      0x4767bede72e4, 0xf022e0a2607d, 0xb4a2c4f08fba, 0x18b351f94beef, 0xb7f3aa6d04bc4,
      0x51bc4be2a12bdb, 0x2074077f6b647aa, 0xc22ff971886b6d0]
GOLDEN = 0x9E3779B97F4A7C15
M64 = (1 << 64) - 1


# ---------------------------------------------------------------- round keys

def round_key(i):
    """v0.8's derive_round_key with the message block set to 0 (as in v1.0)."""
    return (RC[i % 13] ^ (i * GOLDEN)) & M64


def shift_of(i):
    """Rotation amount of round i, in [5, 516]."""
    return ((round_key(i) >> 18) % 512) + 5


def mat_mul(A, B):
    return ((A[0] * B[0] + A[1] * B[2]) % P, (A[0] * B[1] + A[1] * B[3]) % P,
            (A[2] * B[0] + A[3] * B[2]) % P, (A[2] * B[1] + A[3] * B[3]) % P)


def s_power(n):
    return [(1, 0, 0, 1), (0, P - 1, 1, 0), (P - 1, 0, 0, P - 1), (0, 1, P - 1, 0)][n % 4]


def t_power(t):
    return (1, t % P, 0, 1)


def action(rk):
    """S^s T^t with s = (rk & 3) + 1 and t = ((rk >> 2) & 0xFFFF) + 1, as in v0.8."""
    return mat_mul(s_power((rk & 3) + 1), t_power(((rk >> 2) & 0xFFFF) + 1))


KEYS = [(action(round_key(i)), shift_of(i)) for i in range(R)]


# ---------------------------------------------------------------- the round

def abs_half(x):
    """|x - m| on the integer representative x in [0, p)."""
    return x - M if x >= M else M - x


def fold(x, y):
    hx, hy = abs_half(x), abs_half(y)
    return (hx * hx - hy * hy + x) % P, (2 * hx * hy + y) % P


def sl2(s, A):
    a, b, c, d = s
    return ((a * A[0] + b * A[2]) % P, (a * A[1] + b * A[3]) % P,
            (c * A[0] + d * A[2]) % P, (c * A[1] + d * A[3]) % P)


def feistel(s):
    a, b, c, d = s
    fx, fy = fold(c, d)
    return c, d, (a + fx) % P, (b + fy) % P


def xor_repair(b, X):
    """b XOR X, except that the one input mapped to p (all ones) stays in place."""
    t = b ^ X
    return b if t == P else t


def cross_mix(s):
    a, b, c, d = s
    fx, fy = fold(b, d)
    a2 = (a + c * 196883 + fx) % P
    b2 = xor_repair(b, (d * 744) % P)
    c2 = (c + a2 * 143 + fy) % P
    d2 = xor_repair(d, (b2 * 168) % P)
    return a2, b2, c2, d2


def rotl(x, s):
    return ((x << s) | (x >> (W - s))) & ((1 << W) - 1)


def rotate(s, sh):
    a, b, c, d = s
    return rotl(a, sh), b, c, rotl(d, W - sh)


def round_fn(s, i):
    A, sh = KEYS[i]
    s = sl2(s, A)
    for _ in range(4):
        s = feistel(s)
    return rotate(cross_mix(s), sh)


def permute(s):
    for i in range(R):
        s = round_fn(s, i)
    return s


# ---------------------------------------------------------------- the inverse (self-test only)

def adj(A):
    return (A[3], (-A[1]) % P, (-A[2]) % P, A[0])


def feistel_inv(s):
    a, b, c, d = s
    fx, fy = fold(a, b)
    return (c - fx) % P, (d - fy) % P, a, b


def cross_mix_inv(s):
    a2, b2, c2, d2 = s
    d = xor_repair(d2, (b2 * 168) % P)
    b = xor_repair(b2, (d * 744) % P)
    fx, fy = fold(b, d)
    c = (c2 - a2 * 143 - fy) % P
    a = (a2 - c * 196883 - fx) % P
    return a, b, c, d


def round_inv(s, i):
    A, sh = KEYS[i]
    s = rotate(s, W - sh)
    s = cross_mix_inv(s)
    for _ in range(4):
        s = feistel_inv(s)
    return sl2(s, adj(A))


def permute_inv(s):
    for i in reversed(range(R)):
        s = round_inv(s, i)
    return s


# ---------------------------------------------------------------- the sponge

def iv(L=DIGEST_BYTES):
    """The initial state: zero rate, the tag and the digest length in the capacity."""
    return (0, 0, int.from_bytes(TAG, "little"), L)


IV = iv()


def pad(msg):
    padded = bytes(msg) + b"\x01"
    return padded + b"\x00" * ((-len(padded)) % RATE_BYTES)


def elements(msg):
    padded = pad(msg)
    return [int.from_bytes(padded[j:j + WORD_BYTES], "little")
            for j in range(0, len(padded), WORD_BYTES)]


def monsterhash521(msg, L=DIGEST_BYTES):
    """The L-byte digest of msg, for L = 64 (default) or L = 32."""
    assert L in DIGEST_LENGTHS
    s = iv(L)
    es = elements(msg)
    for j in range(0, len(es), 2):
        a, b, c, d = s
        s = permute(((a + es[j]) % P, (b + es[j + 1]) % P, c, d))
    h = L // 2
    return (s[0] % (1 << (8 * h))).to_bytes(h, "little") + (s[1] % (1 << (8 * h))).to_bytes(h, "little")


# ---------------------------------------------------------------- self-tests and vectors

KAT_MESSAGES = [
    ("empty", b""),
    ("abc", b"abc"),
    ("MonsterHash", b"MonsterHash"),
    ("129 bytes 00..80", bytes(range(129))),
    ("130 bytes 00..81", bytes(range(130))),
    ("131 bytes 00..82", bytes(range(131))),
    ("260 bytes i mod 256", bytes(i % 256 for i in range(260))),
    ("quick brown fox", b"The quick brown fox jumps over the lazy dog"),
    ("1000 bytes i mod 251", bytes(i % 251 for i in range(1000))),
]


def self_test():
    rng = random.Random(20261207)
    for i, (A, sh) in enumerate(KEYS):
        assert (A[0] * A[3] - A[1] * A[2]) % P == 1, f"round {i}: det != 1"
        assert A[1] != 0, f"round {i}: m01 = 0"
        assert 5 <= sh <= 516
    keys = {(KEYS[i][0], KEYS[i][1]) for i in range(R)}
    assert len(keys) == R, "two rounds share a key"
    for _ in range(100):
        x = rng.randrange(P)
        sh = rng.randrange(W + 1)
        assert rotl(x, sh) == x * pow(2, sh, P) % P
    for _ in range(50):
        s = tuple(rng.randrange(P) for _ in range(4))
        assert permute_inv(permute(s)) == s
        assert permute(permute_inv(s)) == s
    # the XOR repair's edge case: b XOR X = p
    X = 0x1234567 << 400
    b = P ^ X
    assert xor_repair(b, X) == b and xor_repair(xor_repair(5, X), X) == 5
    for name, msg in KAT_MESSAGES:
        es = elements(msg)
        assert len(es) % 2 == 0 and len(es) >= 2
        assert all(e < 1 << 520 for e in es)
        assert es[-2] != 0 or es[-1] != 0
    # the two digest lengths start from different states and give unrelated digests
    assert iv(32) != iv(64)
    assert monsterhash521(b"abc", 32) != monsterhash521(b"abc", 64)[:32]
    return True


def vectors():
    out = {
        "spec": "MonsterHash-521 draft, 7 December 2026",
        "p": hex(P),
        "rounds": R,
        "iv": [hex(x) for x in IV],
        "iv32": [hex(x) for x in iv(32)],
        "round_keys": [
            {"round": i, "rk": hex(round_key(i)), "s_exp": (round_key(i) & 3) + 1,
             "t_exp": ((round_key(i) >> 2) & 0xFFFF) + 1, "shift": shift_of(i),
             "matrix": [hex(x) for x in KEYS[i][0]]}
            for i in range(R)],
        "permutation": [
            {"input": [hex(x) for x in s], "output": [hex(x) for x in permute(s)]}
            for s in [(0, 0, 0, 0), IV]],
        "hash": [
            {"name": name, "msg_hex": msg.hex(), "digest": monsterhash521(msg).hex()}
            for name, msg in KAT_MESSAGES],
        "hash32": [
            {"name": name, "msg_hex": msg.hex(), "digest": monsterhash521(msg, 32).hex()}
            for name, msg in KAT_MESSAGES],
    }
    return out


if __name__ == "__main__":
    self_test()
    json.dump(vectors(), sys.stdout, indent=1)
    print()
