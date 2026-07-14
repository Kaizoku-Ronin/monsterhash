"""
monstercore — drop-in native accelerator for MonsterHash.
=========================================================

Loads the compiled Rust core (``libmonstercore.so``) via ctypes and exposes a
``monster_hash(data, output_bits)`` that is **byte-for-byte identical** to the
pure-Python ``mtft.monster_hash.MonsterHash(output_bits).digest`` — but ~450x
faster and with sensitive intermediate state zeroized in native code.

If the shared library cannot be found or loaded, this module transparently
falls back to the pure-Python implementation, so importing it is always safe.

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

__all__ = ["monster_hash", "hexdigest", "USING_NATIVE", "version", "library_path"]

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
                _self_check(lib)
                _load.path = path  # type: ignore[attr-defined]
                return lib
            except (OSError, AssertionError):
                continue
    return None


def _native_hash(lib: ctypes.CDLL, data: bytes, output_bits: int) -> bytes:
    buf = ctypes.create_string_buffer(output_bits // 8)
    rc = lib.monstercore_hash(bytes(data), len(data), output_bits, buf)
    if rc != 0:
        raise ValueError(f"monstercore_hash failed (code {rc})")
    return buf.raw


def _self_check(lib: ctypes.CDLL) -> None:
    """One known-answer test at load time; disables native path if it fails."""
    kat = _native_hash(lib, b"abc", 256).hex()
    expected = "cbe66f47431efcf465cbf38b78e6ffc14de9777257dba1ad3fd0351c2be6d084"
    assert kat == expected, "MonsterCore KAT mismatch — refusing native path"


_LIB = _load()
USING_NATIVE: bool = _LIB is not None
library_path: Optional[str] = getattr(_load, "path", None)


def _python_hash(data: bytes, output_bits: int) -> bytes:
    from mtft.monster_hash_v07 import MonsterHashV07
    digest_int = MonsterHashV07(output_bits=min(output_bits, 512)).digest(bytes(data))
    return digest_int.to_bytes(output_bits // 8, "big")


def monster_hash(data: bytes, output_bits: int = 256) -> bytes:
    """MonsterHash digest as raw bytes; native if available, else pure Python."""
    if output_bits not in _VALID:
        raise ValueError("output_bits must be 256 or 512")
    if _LIB is not None:
        return _native_hash(_LIB, data, output_bits)
    return _python_hash(data, output_bits)


def hexdigest(data: bytes, output_bits: int = 256) -> str:
    return monster_hash(data, output_bits).hex()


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
