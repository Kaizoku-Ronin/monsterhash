"""Check the native MonsterHash v1.0 core against the Python reference.

1. Every vector in tests/reference_v10.json (2 permutation outputs are checked by
   the Rust tests; here the 9 digests).
2. 2,000 random messages of 0-300 bytes, native vs mtft.monster_hash_v10.

Build the core first: (cd ../rust && cargo build --release).
"""

import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import monstercore  # noqa: E402
from mtft.monster_hash_v10 import monsterhash  # noqa: E402


def main() -> int:
    if not monstercore.USING_NATIVE_V10:
        print("native v1.0 core not loaded (build rust/ in release mode first)")
        return 1
    ref = json.load(open(os.path.join(HERE, "tests", "reference_v10.json")))
    for v in ref["hash"]:
        got = monstercore.hexdigest_v10(bytes.fromhex(v["msg_hex"]))
        assert got == v["digest"], v["name"]
    rng = random.Random(20261204)
    for _ in range(2000):
        msg = bytes(rng.randrange(256) for _ in range(rng.randrange(301)))
        assert monstercore.monster_hash_v10(msg) == monsterhash(msg)
    print(f"v1.0 OK: {len(ref['hash'])} vectors and 2000 random messages match "
          f"(library {monstercore.library_path}, version {monstercore.version()})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
