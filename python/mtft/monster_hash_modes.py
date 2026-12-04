"""MonsterHash v1.0 modes: reference implementation (proposal of 4 December 2026).

Every mode runs the same 16-round permutation P of MonsterHash v1.0 over
F_p, p = 2^127 - 1, as a sponge with rate (a, b) and capacity (c, d).
Modes differ only in the initial value and in what they absorb:

    IV = (0, 0, TAG, L)

TAG is the mode's ASCII name read little-endian (at most 15 bytes, so below 2^120),
and L is the requested output length in bytes, or 0 for an unbounded output.

    mode     TAG               L          absorbs
    hash     MonsterHash-1.0   32         M                                (unchanged v1.0)
    xof      MonsterXOF-1.0    L or 0     enc(S) || M
    mac      MonsterMAC-1.0    L          keyblock(K) || enc(S) || M
    kdf      MonsterKDF-1.0    L          keyblock(K) || enc(S) || enc(salt) || info
    stream   MonsterSTR-1.0    0          keyblock(K) || enc(S) || enc(nonce)

    enc(X)      = len(X) as 8 bytes little-endian, then X
    keyblock(K) = enc(K), then zero bytes up to a multiple of 30

Padding and absorbing are v1.0's: append 0x01 and zero bytes to a multiple of 30,
add each 30-byte block into (a, b) as two 15-byte little-endian words, apply P.

Output.  The hash mode keeps v1.0's digest: a then b, 16 bytes each (254 bits).
Every other mode squeezes 30 bytes per permutation call: the low 15 bytes of a, then
the low 15 bytes of b, little-endian, applying P before each further 30 bytes.  So
every output byte is uniform up to a statistical distance of about 2^-127, and no
output bit is fixed.

aead_encrypt / aead_decrypt are a product-layer recipe, not a mode: two keys from
MonsterKDF, MonsterSTR for the ciphertext, MonsterMAC over enc(nonce) || enc(ad) || ct.

Run `python -m mtft.monster_hash_modes` from python/ to self-test and print the vectors
as JSON (tests/reference_modes.json; kat_modes.json in monsterhash-LEAN).
"""

import json
import random
import sys

from mtft import monster_hash_v10 as v10
from mtft.monster_hash_v10 import P, RATE_BYTES, permute

WORD_IN = 15                  # bytes per rate word, absorbing and squeezing
LOW120 = (1 << 120) - 1
MIN_KEY_BYTES = 16

TAG_HASH = b"MonsterHash-1.0"
TAG_XOF = b"MonsterXOF-1.0"
TAG_MAC = b"MonsterMAC-1.0"
TAG_KDF = b"MonsterKDF-1.0"
TAG_STR = b"MonsterSTR-1.0"
TAGS = {"hash": TAG_HASH, "xof": TAG_XOF, "mac": TAG_MAC, "kdf": TAG_KDF, "stream": TAG_STR}


# ---------------------------------------------------------------- encodings

def enc(x):
    """Length-prefixed string: 8-byte little-endian length, then the bytes."""
    x = bytes(x)
    return len(x).to_bytes(8, "little") + x


def keyblock(k):
    """enc(K) padded with zero bytes to whole 30-byte blocks."""
    e = enc(k)
    return e + b"\x00" * ((-len(e)) % RATE_BYTES)


def iv(tag, length):
    assert len(tag) <= 15
    assert 0 <= length < P
    return (0, 0, int.from_bytes(tag, "little"), length)


# ---------------------------------------------------------------- the sponge object

class Sponge:
    """Absorb any number of byte strings, then squeeze any number of bytes."""

    def __init__(self, tag, length):
        self.state = iv(tag, length)
        self.buf = b""
        self.squeezing = False
        self.out = b""
        self.calls = 0          # permutation calls, for cost accounting

    def copy(self):
        s = Sponge.__new__(Sponge)
        s.state, s.buf, s.squeezing, s.out, s.calls = (
            self.state, self.buf, self.squeezing, self.out, self.calls)
        return s

    def _block(self, blk):
        a, b, c, d = self.state
        x = int.from_bytes(blk[:WORD_IN], "little")
        y = int.from_bytes(blk[WORD_IN:], "little")
        self.state = permute(((a + x) % P, (b + y) % P, c, d))
        self.calls += 1

    def absorb(self, data):
        if self.squeezing:
            raise ValueError("absorb after squeeze")
        self.buf += bytes(data)
        while len(self.buf) >= RATE_BYTES:
            self._block(self.buf[:RATE_BYTES])
            self.buf = self.buf[RATE_BYTES:]
        return self

    def _finish(self):
        last = self.buf + b"\x01"
        last += b"\x00" * ((-len(last)) % RATE_BYTES)
        self.buf = b""
        self._block(last)
        self.squeezing = True

    def rate_words(self):
        """v1.0's digest form: finish absorbing and return (a, b)."""
        if not self.squeezing:
            self._finish()
        return self.state[0], self.state[1]

    def squeeze(self, n):
        if not self.squeezing:
            self._finish()
            self.out = self._emit()
        res = b""
        while len(res) < n:
            if not self.out:
                self.state = permute(self.state)
                self.calls += 1
                self.out = self._emit()
            take = min(n - len(res), len(self.out))
            res += self.out[:take]
            self.out = self.out[take:]
        return res

    def _emit(self):
        a, b = self.state[0], self.state[1]
        return (a & LOW120).to_bytes(WORD_IN, "little") + (b & LOW120).to_bytes(WORD_IN, "little")


# ---------------------------------------------------------------- the modes

def hash256(msg):
    """MonsterHash-1.0: v1.0's 32-byte digest (254 bits; bits 127 and 255 are 0)."""
    a, b = Sponge(TAG_HASH, 32).absorb(msg).rate_words()
    return a.to_bytes(16, "little") + b.to_bytes(16, "little")


def xof(data, length, custom=b""):
    """MonsterXOF-1.0 with a fixed output length: outputs of different lengths are unrelated."""
    if length < 1:
        raise ValueError("length must be at least 1 byte")
    return Sponge(TAG_XOF, length).absorb(enc(custom)).absorb(data).squeeze(length)


def xof_reader(data, custom=b""):
    """MonsterXOF-1.0 unbounded (L = 0): call .squeeze(n) repeatedly; outputs are prefixes."""
    return Sponge(TAG_XOF, 0).absorb(enc(custom)).absorb(data)


def _keyed(tag, key, length):
    key = bytes(key)
    if len(key) < MIN_KEY_BYTES:
        raise ValueError(f"key must be at least {MIN_KEY_BYTES} bytes")
    return Sponge(tag, length).absorb(keyblock(key))


class MAC:
    """MonsterMAC-1.0.  The state after the key block is computed once and reused."""

    def __init__(self, key, length=32, custom=b""):
        if length < 1:
            raise ValueError("length must be at least 1 byte")
        self.length = length
        self._base = _keyed(TAG_MAC, key, length).absorb(enc(custom))

    def tag(self, msg):
        return self._base.copy().absorb(msg).squeeze(self.length)

    def verify(self, msg, t):
        expect = self.tag(msg)
        if len(t) != len(expect):
            return False
        diff = 0
        for x, y in zip(expect, t):
            diff |= x ^ y
        return diff == 0


def mac(key, msg, length=32, custom=b""):
    return MAC(key, length, custom).tag(msg)


def kdf(key, info=b"", length=32, custom=b"", salt=b""):
    """MonsterKDF-1.0: derive `length` bytes of key material.  Not a password hash."""
    if length < 1:
        raise ValueError("length must be at least 1 byte")
    s = _keyed(TAG_KDF, key, length)
    return s.absorb(enc(custom)).absorb(enc(salt)).absorb(info).squeeze(length)


def stream(key, nonce, length, custom=b""):
    """MonsterSTR-1.0: the first `length` bytes of the keystream for (key, nonce)."""
    return stream_reader(key, nonce, custom).squeeze(length)


def stream_reader(key, nonce, custom=b""):
    return _keyed(TAG_STR, key, 0).absorb(enc(custom)).absorb(enc(nonce))


def stream_xor(key, nonce, data, custom=b""):
    """Encrypt or decrypt: data XOR keystream.  Never reuse a nonce under one key."""
    ks = stream(key, nonce, len(data), custom)
    return bytes(x ^ y for x, y in zip(data, ks))


# ---------------------------------------------------------------- encryption recipe (product layer)

AEAD_CUSTOM = b"MonsterAEAD-1.0"
NONCE_BYTES = 16
TAG_BYTES = 32


def _aead_keys(key):
    return (kdf(key, b"enc", 32, AEAD_CUSTOM), kdf(key, b"mac", 32, AEAD_CUSTOM))


def aead_encrypt(key, nonce, plaintext, ad=b""):
    """Encrypt-then-MAC from the modes.  Wire format: nonce (16) || ciphertext || tag (32)."""
    if len(nonce) != NONCE_BYTES:
        raise ValueError("nonce must be 16 bytes")
    k_enc, k_mac = _aead_keys(key)
    ct = stream_xor(k_enc, nonce, plaintext)
    tag = mac(k_mac, enc(nonce) + enc(ad) + ct, TAG_BYTES)
    return bytes(nonce) + ct + tag


def aead_decrypt(key, packet, ad=b""):
    if len(packet) < NONCE_BYTES + TAG_BYTES:
        raise ValueError("packet too short")
    nonce, ct, tag = packet[:NONCE_BYTES], packet[NONCE_BYTES:-TAG_BYTES], packet[-TAG_BYTES:]
    k_enc, k_mac = _aead_keys(key)
    if not MAC(k_mac, TAG_BYTES).verify(enc(nonce) + enc(ad) + ct, tag):
        raise ValueError("authentication failed")
    return stream_xor(k_enc, nonce, ct)


# ---------------------------------------------------------------- the products' call signature

def monster_hash(data, output_bits=256):
    """Drop-in for the products' monster_hash(data, output_bits).

    256 returns the canonical MonsterHash-1.0 digest.  Any other whole number of bytes
    returns MonsterXOF-1.0 at that length, so 512 gives 64 uniform bytes.  There is no
    silent fallback: a bad size raises.
    """
    if output_bits == 256:
        return hash256(data)
    if output_bits <= 0 or output_bits % 8:
        raise ValueError("output_bits must be a positive multiple of 8")
    return xof(data, output_bits // 8)


# ---------------------------------------------------------------- self-test and vectors

def self_test():
    rng = random.Random(20261204)
    # 1. the hash mode is exactly v1.0, including the streaming absorber
    for _, msg in v10.KAT_MESSAGES:
        assert hash256(msg) == v10.monsterhash(msg)
    for _ in range(50):
        msg = bytes(rng.randrange(256) for _ in range(rng.randrange(200)))
        s = Sponge(TAG_HASH, 32)
        cut = rng.randrange(len(msg) + 1)
        s.absorb(msg[:cut]).absorb(msg[cut:])
        a, b = s.rate_words()
        assert a.to_bytes(16, "little") + b.to_bytes(16, "little") == v10.monsterhash(msg)
    # 2. tags are distinct field elements below 2^120
    vals = [int.from_bytes(t, "little") for t in TAGS.values()]
    assert len(set(vals)) == len(vals) and all(v < 1 << 120 for v in vals)
    # 3. enc and keyblock are injective on the cases that matter
    assert enc(b"ab") + b"c" != enc(b"a") + b"bc"
    for n in range(0, 70):
        kb = keyblock(bytes(n))
        assert len(kb) % RATE_BYTES == 0 and kb[:8] == n.to_bytes(8, "little")
    # 4. squeezing in pieces equals squeezing at once
    r1, r2 = xof_reader(b"pieces"), xof_reader(b"pieces")
    whole = r1.squeeze(200)
    parts = b"".join(r2.squeeze(k) for k in (1, 29, 30, 31, 7, 102))
    assert whole == parts
    # 5. fixed lengths are unrelated; unbounded outputs are prefixes
    assert xof(b"m", 64)[:32] != xof(b"m", 32)
    assert xof_reader(b"m").squeeze(64)[:32] == xof_reader(b"m").squeeze(32)
    assert stream(bytes(32), b"n", 100)[:40] == stream(bytes(32), b"n", 40)
    # 6. the custom string, key, salt and nonce each change the output
    k = bytes(range(32))
    assert xof(b"m", 32, b"A") != xof(b"m", 32, b"B")
    assert mac(k, b"m") != mac(bytes(32), b"m")
    assert kdf(k, b"i", salt=b"s1") != kdf(k, b"i", salt=b"s2")
    assert stream(k, b"n1", 32) != stream(k, b"n2", 32)
    # 7. stream encryption round-trips
    pt = bytes(rng.randrange(256) for _ in range(333))
    assert stream_xor(k, b"nonce", stream_xor(k, b"nonce", pt)) == pt
    # 8. MAC object reuse equals one-shot; verify rejects a flipped bit
    m = MAC(k)
    assert m.tag(b"x") == mac(k, b"x") and m.tag(b"y") == mac(k, b"y")
    t = m.tag(b"x")
    assert m.verify(b"x", t) and not m.verify(b"x", bytes([t[0] ^ 1]) + t[1:])
    # 9. short keys are refused, as are zero lengths
    for bad in (lambda: mac(bytes(15), b""), lambda: xof(b"", 0), lambda: kdf(k, length=0)):
        try:
            bad()
            raise AssertionError("accepted a bad argument")
        except ValueError:
            pass
    # 10. the shim
    assert monster_hash(b"abc", 256) == v10.monsterhash(b"abc")
    assert monster_hash(b"abc", 512) == xof(b"abc", 64)
    # 11. the encryption recipe round-trips and rejects any flipped bit or wrong AD
    n = bytes(range(16))
    pkt = aead_encrypt(k, n, pt, b"ad")
    assert aead_decrypt(k, pkt, b"ad") == pt
    for i in (0, 16, len(pkt) - 1):
        bad = bytearray(pkt)
        bad[i] ^= 0x80
        try:
            aead_decrypt(k, bytes(bad), b"ad")
            raise AssertionError("accepted a tampered packet")
        except ValueError:
            pass
    try:
        aead_decrypt(k, pkt, b"other")
        raise AssertionError("accepted the wrong associated data")
    except ValueError:
        pass
    return True


VECTOR_INPUTS = [("empty", b""), ("abc", b"abc"), ("29 bytes 00..1c", bytes(range(29))),
                 ("30 bytes 00..1d", bytes(range(30))),
                 ("quick brown fox", b"The quick brown fox jumps over the lazy dog")]
KEY = bytes(range(32))


def vectors():
    out = {"spec": "MonsterHash v1.0 modes, proposal of 4 December 2026",
           "tags": {k: {"ascii": v.decode(), "word": hex(int.from_bytes(v, "little"))}
                    for k, v in TAGS.items()},
           "key_hex": KEY.hex(), "xof": [], "xof_unbounded_64": [], "mac": [], "kdf": [],
           "stream": [], "shim_512": []}
    for name, msg in VECTOR_INPUTS:
        for L in (20, 32, 64):
            out["xof"].append({"name": name, "msg_hex": msg.hex(), "custom": "",
                               "length": L, "out": xof(msg, L).hex()})
        out["xof_unbounded_64"].append({"name": name, "msg_hex": msg.hex(),
                                        "out": xof_reader(msg).squeeze(64).hex()})
        out["mac"].append({"name": name, "msg_hex": msg.hex(), "custom": "MonsterShield",
                           "length": 32, "out": mac(KEY, msg, 32, b"MonsterShield").hex()})
        out["shim_512"].append({"name": name, "msg_hex": msg.hex(),
                                "out": monster_hash(msg, 512).hex()})
    out["xof"].append({"name": "abc", "msg_hex": b"abc".hex(), "custom": "MoonBeam",
                       "length": 32, "out": xof(b"abc", 32, b"MoonBeam").hex()})
    for info, salt, L in ((b"", b"", 32), (b"session", b"salt", 32), (b"session", b"salt", 64)):
        out["kdf"].append({"info": info.decode(), "salt": salt.decode(), "custom": "",
                           "length": L, "out": kdf(KEY, info, L, b"", salt).hex()})
    for nonce in (b"", bytes(16)):
        out["stream"].append({"nonce_hex": nonce.hex(), "custom": "", "length": 64,
                              "out": stream(KEY, nonce, 64).hex()})
    pt = b"196883 is the dimension of the Monster's smallest faithful representation"
    out["aead"] = [{"nonce_hex": bytes(range(16)).hex(), "ad": "block_height=143",
                    "pt_hex": pt.hex(),
                    "packet": aead_encrypt(KEY, bytes(range(16)), pt, b"block_height=143").hex()}]
    return out


if __name__ == "__main__":
    v10.self_test()
    self_test()
    json.dump(vectors(), sys.stdout, indent=1)
    print()
