#!/usr/bin/env python3
"""
verify.py — prove the Rust core is bit-exact to the Python MonsterHash v0.8
reference, and benchmark it.

Run from python/ after building the Rust library (`cargo build --release` in
../rust). Exit code 0 iff every vector matches.
"""
import ctypes
import json
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mtft.monster_hash_v08 import MonsterHashV08  # noqa: E402


def py_hex(data: bytes, ob: int) -> str:
    return MonsterHashV08(output_bits=min(ob, 512)).hexdigest(bytes(data))


def find_lib() -> str:
    names = ["libmonstercore.so", "monstercore.dll", "libmonstercore.dylib"]
    roots = [
        os.path.join(HERE, "..", "rust", "target", "release"),
        os.path.join(HERE, "prebuilt"),
        HERE,
    ]
    for root in roots:
        for n in names:
            p = os.path.join(root, n)
            if os.path.isfile(p):
                return p
    print("ERROR: build first — `cd rust && cargo build --release`.")
    sys.exit(2)


def main() -> int:
    lib = ctypes.CDLL(find_lib())
    lib.monstercore_hash.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                                     ctypes.c_uint, ctypes.c_char_p]
    lib.monstercore_hash.restype = ctypes.c_int

    def mc(data: bytes, ob: int) -> str:
        buf = ctypes.create_string_buffer(ob // 8)
        assert lib.monstercore_hash(bytes(data), len(data), ob, buf) == 0
        return buf.raw.hex()

    fails = 0
    ref = json.load(open(os.path.join(HERE, "tests", "reference_v08.json")))
    for v in ref["vectors"]:
        if mc(bytes.fromhex(v["inhex"]), v["ob"]) != v["out"]:
            fails += 1
            print(f"  stored mismatch: {v['name']}/{v['ob']}")
    print(f"stored vectors      : {len(ref['vectors']) - fails}/{len(ref['vectors'])}")

    rng = random.Random(0xC0FFEE)
    r_fail = 0
    N = 500
    for _ in range(N):
        d = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 400)))
        for ob in (256, 512):
            if mc(d, ob) != py_hex(d, ob):
                r_fail += 1
    fails += r_fail
    print(f"live random         : {2 * N - r_fail}/{2 * N}")

    e_fail = 0
    for L in range(0, 40):
        d = bytes((i * 31 + 7) & 0xFF for i in range(L))
        for ob in (256, 512):
            if mc(d, ob) != py_hex(d, ob):
                e_fail += 1
    fails += e_fail
    print(f"padding edges 0..39 : {80 - e_fail}/80")

    big = bytes(1024 * 1024)
    t = time.perf_counter()
    for _ in range(10):
        mc(big, 256)
    mbps = 1.0 / ((time.perf_counter() - t) / 10)
    print(f"throughput          : {mbps:.2f} MB/s")

    print("\n" + ("BIT-EXACT v0.8 OK" if fails == 0 else f"*** {fails} MISMATCHES ***"))
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
