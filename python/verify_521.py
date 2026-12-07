"""Check the native MonsterHash-521 core against the Python reference.

1. Every digest in tests/reference_521.json, at both lengths (the 2 permutation
   outputs are checked by the Rust tests; here the 18 digests).
2. 2,000 random messages of 0-400 bytes, native vs mtft.monster_hash_521, each at
   a random one of the two digest lengths.
3. A digest length other than 32 or 64 is refused.

Build the core first: (cd ../rust && cargo build --release).
"""

import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import monstercore  # noqa: E402
from mtft.monster_hash_521 import monsterhash521  # noqa: E402


def main() -> int:
    if not monstercore.USING_NATIVE_521:
        print("native MonsterHash-521 core not loaded (build rust/ in release mode first)")
        return 1
    ref = json.load(open(os.path.join(HERE, "tests", "reference_521.json")))
    count = 0
    for key, length in (("hash", 64), ("hash32", 32)):
        for v in ref[key]:
            got = monstercore.hexdigest_521(bytes.fromhex(v["msg_hex"]), length)
            assert got == v["digest"], (key, v["name"])
            count += 1
    rng = random.Random(20261207)
    for _ in range(2000):
        msg = bytes(rng.randrange(256) for _ in range(rng.randrange(401)))
        length = rng.choice((32, 64))
        assert monstercore.monster_hash_521(msg, length) == monsterhash521(msg, length)
    try:
        monstercore.monster_hash_521(b"abc", 48)
    except ValueError:
        pass
    else:
        raise AssertionError("a 48-byte digest was not refused")
    print(f"MonsterHash-521 OK: {count} vectors and 2000 random messages match "
          f"(library {monstercore.library_path}, version {monstercore.version()})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
