"""
monstercore — drop-in native accelerator for MonsterHash.
=========================================================

Loads the compiled Rust core (``libmonstercore.so``) via ctypes and exposes a
``monster_hash(data, output_bits)`` that is **byte-for-byte identical** to the
pure-Python ``mtft.monster_hash.MonsterHash(output_bits).digest`` — but ~450x
faster and with sensitive intermediate state zeroized in native code.

If the shared library cannot be found or loaded, this module transparently
falls back to the pure-Python implementation, so importing it is always safe.

**MonsterHash v1.0** (the true sponge over 2^127 - 1) is ``monster_hash_v10(data)``:
a 32-byte digest, native when the library has ``monstercore_hash_v10`` (crate
0.5.0+) and passes its known-answer test, otherwise the Python reference
``mtft.monster_hash_v10``. ``monster_hash`` stays MonsterHash v0.8 for data
already hashed with it; v1.0 digests differ from v0.8's on every input.

Usage
-----
Direct::

    from monstercore import monster_hash, USING_NATIVE
    tag = monster_hash(b"message", 256)

Accelerate the whole MonsterShield / MoonBeam stack (which funnels every
symmetric primitive through ``monster_security.monster_hash``)::

    import monster_security, monstercore
    if monstercore.USING_NATIVE:
        monster_security.monster_hash = monstercore.monster_hash

That single reassignment speeds up the KDF, MAC, AEAD, SIV and channel layers
at once, because they are all defined in terms of ``monster_hash``.
"""

from __future__ import annotations

import ctypes
import os
import sys
from typing import Optional

__all__ = ["monster_hash", "hexdigest", "monster_hash_v10", "hexdigest_v10",
           "USING_NATIVE", "USING_NATIVE_V10", "version", "library_path"]

_VALID = (256, 512)


def _candidate_paths() -> list[str]:
    """Where to look for the shared library, most specific first."""
    if sys.platform == "darwin":
        names = ["libmonstercore.dylib", "libmonstercore.so"]
    elif os.name == "nt":
        names = ["monstercore.dll", "libmonstercore.dll"]
    else:
        names = ["libmonstercore.so"]

    roots = [
        os.environ.get("MONSTERCORE_LIB", ""),          # explicit override (full path or dir)
        os.path.dirname(os.path.abspath(__file__)),      # next to this file
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "target", "release"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rust", "target", "release"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "target", "release"),
    ]
    out: list[str] = []
    for root in roots:
        if not root:
            continue
        if os.path.isfile(root):        # override may be a full path
            out.append(root)
            continue
        for n in names:
            out.append(os.path.join(root, n))
    return out


def _load() -> Optional[ctypes.CDLL]:
    for path in _candidate_paths():
        if os.path.isfile(path):
            try:
                lib = ctypes.CDLL(path)
                lib.monstercore_hash.argtypes = [
                    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint, ctypes.c_char_p,
                ]
                lib.monstercore_hash.restype = ctypes.c_int
                lib.monstercore_version.restype = ctypes.c_uint
                if hasattr(lib, "monstercore_hash_v10"):
                    lib.monstercore_hash_v10.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                    ]
                    lib.monstercore_hash_v10.restype = ctypes.c_int
                _load.path = path  # type: ignore[attr-defined]
                return lib
            except OSError:
                continue
    return None


def _native_hash(lib: ctypes.CDLL, data: bytes, output_bits: int) -> bytes:
    buf = ctypes.create_string_buffer(output_bits // 8)
    rc = lib.monstercore_hash(bytes(data), len(data), output_bits, buf)
    if rc != 0:
        raise ValueError(f"monstercore_hash failed (code {rc})")
    return buf.raw


def _v08_ok(lib: Optional[ctypes.CDLL]) -> bool:
    """v0.8 known-answer test at load time (tests/reference_v08.json, "abc" at 256
    bits); the native v0.8 path is used only if it passes.  Until crate 0.5.0 this
    expected the stale value cbe66f47..., which silently disabled the native core."""
    if lib is None:
        return False
    expected = "115d281b648c288a7b0a51ab34d19d5fb3ba72e281a0ba6fc9ef3e6e37df8caa"
    return _native_hash(lib, b"abc", 256).hex() == expected


def _native_hash_v10(lib: ctypes.CDLL, data: bytes) -> bytes:
    buf = ctypes.create_string_buffer(32)
    rc = lib.monstercore_hash_v10(bytes(data), len(data), buf)
    if rc != 0:
        raise ValueError(f"monstercore_hash_v10 failed (code {rc})")
    return buf.raw


def _v10_ok(lib: Optional[ctypes.CDLL]) -> bool:
    """v1.0 known-answer test (python/tests/reference_v10.json, "abc")."""
    if lib is None or not hasattr(lib, "monstercore_hash_v10"):
        return False
    expected = "91493b8242248b5c9b0af6f9f97a6723c677105b64b340c3fba6be38f8f0ec51"
    return _native_hash_v10(lib, b"abc").hex() == expected


_LIB = _load()
USING_NATIVE: bool = _v08_ok(_LIB)
USING_NATIVE_V10: bool = _v10_ok(_LIB)
library_path: Optional[str] = getattr(_load, "path", None)


def _python_hash(data: bytes, output_bits: int) -> bytes:
    from mtft.monster_hash_v08 import MonsterHashV08
    digest_int = MonsterHashV08(output_bits=min(output_bits, 512)).digest(bytes(data))
    return digest_int.to_bytes(output_bits // 8, "big")


def monster_hash(data: bytes, output_bits: int = 256) -> bytes:
    """MonsterHash digest as raw bytes; native if available, else pure Python."""
    if output_bits not in _VALID:
        raise ValueError("output_bits must be 256 or 512")
    if USING_NATIVE:
        return _native_hash(_LIB, data, output_bits)  # type: ignore[arg-type]
    return _python_hash(data, output_bits)


def hexdigest(data: bytes, output_bits: int = 256) -> str:
    return monster_hash(data, output_bits).hex()


def monster_hash_v10(data: bytes) -> bytes:
    """MonsterHash v1.0: the 32-byte digest; native if available, else pure Python."""
    if USING_NATIVE_V10:
        return _native_hash_v10(_LIB, data)  # type: ignore[arg-type]
    from mtft.monster_hash_v10 import monsterhash
    return monsterhash(bytes(data))


def hexdigest_v10(data: bytes) -> str:
    return monster_hash_v10(data).hex()


def version() -> Optional[str]:
    """Native core version as 'major.minor.patch', or None if not loaded."""
    if _LIB is None:
        return None
    v = _LIB.monstercore_version()
    return f"{(v >> 16) & 0xFF}.{(v >> 8) & 0xFF}.{v & 0xFF}"


if __name__ == "__main__":
    print(f"native available : {USING_NATIVE}")
    print(f"library          : {library_path}")
    print(f"version          : {version()}")
    print(f"hash(b'abc',256) : {hexdigest(b'abc', 256)}")
    print(f"native v1.0      : {USING_NATIVE_V10}")
    print(f"v1.0 hash(b'abc'): {hexdigest_v10(b'abc')}")
