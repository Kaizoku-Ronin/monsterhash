"""Check the native MonsterHash v1.0 modes against the Python reference.

1. Every vector in tests/reference_modes.json (the unbounded-XOF vectors are
   checked by the Rust tests, which have the reader).
2. 300 random cases for each of XOF, MAC, KDF, stream and the AEAD recipe,
   native vs mtft.monster_hash_modes, and tampered packets are refused.

Build the core first: (cd ../rust && cargo build --release).
"""

import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import monstercore  # noqa: E402
from mtft import monster_hash_modes as ref  # noqa: E402


def main() -> int:
    if not monstercore.USING_NATIVE_MODES:
        print("native v1.0 modes not loaded (build rust/ in release mode first)")
        return 1
    v = json.load(open(os.path.join(HERE, "tests", "reference_modes.json")))
    key = bytes.fromhex(v["key_hex"])
    n = 0
    for x in v["xof"]:
        assert monstercore.xof(bytes.fromhex(x["msg_hex"]), x["length"],
                               x["custom"].encode()).hex() == x["out"], x
        n += 1
    for x in v["mac"]:
        assert monstercore.mac(key, bytes.fromhex(x["msg_hex"]), x["length"],
                               x["custom"].encode()).hex() == x["out"], x
        n += 1
    for x in v["kdf"]:
        assert monstercore.kdf(key, x["info"].encode(), x["length"], x["custom"].encode(),
                               x["salt"].encode()).hex() == x["out"], x
        n += 1
    for x in v["stream"]:
        ks = monstercore.stream_xor(key, bytes.fromhex(x["nonce_hex"]), bytes(x["length"]),
                                    x["custom"].encode())
        assert ks.hex() == x["out"], x
        n += 1
    for x in v["shim_512"]:
        assert monstercore.monster_hash_v10(bytes.fromhex(x["msg_hex"]), 512).hex() == x["out"], x
        n += 1
    for x in v["aead"]:
        nonce, pt, ad = bytes.fromhex(x["nonce_hex"]), bytes.fromhex(x["pt_hex"]), x["ad"].encode()
        pkt = monstercore.aead_encrypt(key, nonce, pt, ad)
        assert pkt.hex() == x["packet"]
        assert monstercore.aead_decrypt(key, pkt, ad) == pt
        n += 1
    rng = random.Random(20261204)

    def rb(lo, hi):
        return bytes(rng.randrange(256) for _ in range(rng.randrange(lo, hi + 1)))

    for _ in range(300):
        msg, custom, k, L = rb(0, 100), rb(0, 20), rb(16, 64), rng.randrange(1, 100)
        assert monstercore.xof(msg, L, custom) == ref.xof(msg, L, custom)
        assert monstercore.mac(k, msg, L, custom) == ref.mac(k, msg, L, custom)
        salt = rb(0, 40)
        assert monstercore.kdf(k, msg, L, custom, salt) == ref.kdf(k, msg, L, custom, salt)
        nonce = rb(0, 32)
        assert monstercore.stream_xor(k, nonce, msg, custom) == ref.stream_xor(k, nonce, msg, custom)
        nonce16, ad = rb(16, 16), rb(0, 40)
        pkt = monstercore.aead_encrypt(k, nonce16, msg, ad)
        assert pkt == ref.aead_encrypt(k, nonce16, msg, ad)
        assert monstercore.aead_decrypt(k, pkt, ad) == msg
        bad = bytearray(pkt)
        bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
        try:
            monstercore.aead_decrypt(k, bytes(bad), ad)
            raise AssertionError("accepted a tampered packet")
        except ValueError:
            pass
    for bad_call in (lambda: monstercore.mac(bytes(15), b"x"), lambda: monstercore.xof(b"x", 0),
                     lambda: monstercore.monster_hash_v10(b"x", 7)):
        try:
            bad_call()
            raise AssertionError("accepted a bad argument")
        except ValueError:
            pass
    print(f"modes OK: {n} vectors and 1,500 random cases match, tampering refused "
          f"(library {monstercore.library_path}, version {monstercore.version()})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
