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

**MonsterHash-521** (crate 0.7.0+), the high-security tier over 2^521 - 1, is
``monster_hash_521(data, digest_bytes)``: a 64-byte digest (claim 2^256) by
default, or 32 bytes (claim 2^128). Native when the library has
``monstercore_hash_521`` and passes its known-answer test, otherwise the Python
reference ``mtft.monster_hash_521``.

**The v1.0 modes** (crate 0.6.0+): ``xof``, ``mac``, ``kdf``, ``stream_xor``,
``aead_encrypt`` and ``aead_decrypt``, native when the library has them and passes
a known-answer test, otherwise the Python reference ``mtft.monster_hash_modes``.
``monster_hash_v10(data, output_bits)`` is the products' call: 256 gives the
32-byte hash, any other positive multiple of 8 gives the XOF at that length.
Keys must be at least 16 bytes (use 32); never reuse a nonce under one key.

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
           "monster_hash_521", "hexdigest_521",
           "xof", "mac", "kdf", "stream_xor", "aead_encrypt", "aead_decrypt",
           "USING_NATIVE_MODES", "USING_NATIVE_521",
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
                if hasattr(lib, "monstercore_hash_521"):
                    lib.monstercore_hash_521.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_char_p,
                    ]
                    lib.monstercore_hash_521.restype = ctypes.c_int
                if hasattr(lib, "monstercore_xof"):
                    u8p, sz = ctypes.c_char_p, ctypes.c_size_t
                    lib.monstercore_xof.argtypes = [u8p, sz, u8p, sz, u8p, sz]
                    lib.monstercore_mac.argtypes = [u8p, sz, u8p, sz, u8p, sz, u8p, sz]
                    lib.monstercore_kdf.argtypes = [u8p, sz, u8p, sz, u8p, sz, u8p, sz, u8p, sz]
                    lib.monstercore_stream_xor.argtypes = [u8p, sz, u8p, sz, u8p, sz, u8p, sz, u8p]
                    lib.monstercore_aead_encrypt.argtypes = [u8p, sz, u8p, u8p, sz, u8p, sz, u8p]
                    lib.monstercore_aead_decrypt.argtypes = [u8p, sz, u8p, sz, u8p, sz, u8p]
                    for f in (lib.monstercore_xof, lib.monstercore_mac, lib.monstercore_kdf,
                              lib.monstercore_stream_xor, lib.monstercore_aead_encrypt,
                              lib.monstercore_aead_decrypt):
                        f.restype = ctypes.c_int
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


def _native_hash_521(lib: ctypes.CDLL, data: bytes, digest_bytes: int) -> bytes:
    buf = ctypes.create_string_buffer(digest_bytes)
    rc = lib.monstercore_hash_521(bytes(data), len(data), digest_bytes, buf)
    if rc != 0:
        raise ValueError(f"monstercore_hash_521 failed (code {rc})")
    return buf.raw


def _v521_ok(lib: Optional[ctypes.CDLL]) -> bool:
    """MonsterHash-521 known-answer test (python/tests/reference_521.json, "abc",
    both digest lengths)."""
    if lib is None or not hasattr(lib, "monstercore_hash_521"):
        return False
    expected64 = ("49955e8a861d75fd7b056db99f53631e66da8d9db2cd54c6355626e6b405d6ef"
                  "cdbc61aa43e5362bd96e967d1c437a59341534a4e5ab13652787579a63314292")
    expected32 = "c7772ac9d34ca8eb674da83eeebb801c1edf76cfea6da9772108a74eae79daff"
    return (_native_hash_521(lib, b"abc", 64).hex() == expected64
            and _native_hash_521(lib, b"abc", 32).hex() == expected32)


def _rc(rc: int, what: str) -> None:
    if rc == -5:
        raise ValueError("authentication failed")
    if rc == -4:
        raise ValueError(f"{what}: refused argument (key under 16 bytes, zero length, "
                         "or packet under 48 bytes)")
    if rc != 0:
        raise ValueError(f"monstercore {what} failed (code {rc})")


def _n_xof(lib: ctypes.CDLL, data: bytes, length: int, custom: bytes) -> bytes:
    out = ctypes.create_string_buffer(max(length, 1))
    _rc(lib.monstercore_xof(data, len(data), custom, len(custom), out, length), "xof")
    return out.raw[:length]


def _modes_ok(lib: Optional[ctypes.CDLL]) -> bool:
    """Modes known-answer test (python/tests/reference_modes.json, XOF of "abc", 32 bytes)."""
    if lib is None or not hasattr(lib, "monstercore_xof"):
        return False
    expected = "f28c5adb646742d6809cf950c5eab7a17f14b137c386535589d81339aedd662f"
    return _n_xof(lib, b"abc", 32, b"").hex() == expected


_LIB = _load()
USING_NATIVE: bool = _v08_ok(_LIB)
USING_NATIVE_V10: bool = _v10_ok(_LIB)
USING_NATIVE_521: bool = _v521_ok(_LIB)
USING_NATIVE_MODES: bool = _modes_ok(_LIB)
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


def monster_hash_v10(data: bytes, output_bits: int = 256) -> bytes:
    """MonsterHash v1.0. 256 bits: the 32-byte digest (254 bits; bits 127 and 255
    are 0). Any other positive multiple of 8: MonsterXOF-1.0 at that length, every
    bit used. Native if available, else pure Python. A bad size raises."""
    if output_bits != 256:
        if output_bits <= 0 or output_bits % 8:
            raise ValueError("output_bits must be a positive multiple of 8")
        return xof(data, output_bits // 8)
    if USING_NATIVE_V10:
        return _native_hash_v10(_LIB, data)  # type: ignore[arg-type]
    from mtft.monster_hash_v10 import monsterhash
    return monsterhash(bytes(data))


def monster_hash_521(data: bytes, digest_bytes: int = 64) -> bytes:
    """MonsterHash-521, the high-security tier: the 64-byte digest (claim 2^256),
    or the 32-byte option (claim 2^128). The two lengths give unrelated digests.
    Native if available, else pure Python. Any other length raises."""
    if digest_bytes not in (32, 64):
        raise ValueError("digest_bytes must be 32 or 64")
    if USING_NATIVE_521:
        return _native_hash_521(_LIB, data, digest_bytes)  # type: ignore[arg-type]
    from mtft.monster_hash_521 import monsterhash521
    return monsterhash521(bytes(data), digest_bytes)


def hexdigest_521(data: bytes, digest_bytes: int = 64) -> str:
    return monster_hash_521(data, digest_bytes).hex()


def _ref():
    from mtft import monster_hash_modes
    return monster_hash_modes


def xof(data: bytes, length: int, custom: bytes = b"") -> bytes:
    """MonsterXOF-1.0: `length` bytes; outputs of different lengths are unrelated."""
    data, custom = bytes(data), bytes(custom)
    if USING_NATIVE_MODES:
        return _n_xof(_LIB, data, length, custom)  # type: ignore[arg-type]
    return _ref().xof(data, length, custom)


def mac(key: bytes, msg: bytes, length: int = 32, custom: bytes = b"") -> bytes:
    """MonsterMAC-1.0: the `length`-byte tag of `msg` under `key` (at least 16 bytes)."""
    key, msg, custom = bytes(key), bytes(msg), bytes(custom)
    if USING_NATIVE_MODES:
        out = ctypes.create_string_buffer(max(length, 1))
        _rc(_LIB.monstercore_mac(key, len(key), custom, len(custom), msg, len(msg),  # type: ignore[union-attr]
                                 out, length), "mac")
        return out.raw[:length]
    return _ref().mac(key, msg, length, custom)


def kdf(key: bytes, info: bytes = b"", length: int = 32, custom: bytes = b"",
        salt: bytes = b"") -> bytes:
    """MonsterKDF-1.0: `length` bytes of key material. Not a password hash: run
    passwords through Argon2id first."""
    key, info, custom, salt = bytes(key), bytes(info), bytes(custom), bytes(salt)
    if USING_NATIVE_MODES:
        out = ctypes.create_string_buffer(max(length, 1))
        _rc(_LIB.monstercore_kdf(key, len(key), custom, len(custom), salt, len(salt),  # type: ignore[union-attr]
                                 info, len(info), out, length), "kdf")
        return out.raw[:length]
    return _ref().kdf(key, info, length, custom, salt)


def stream_xor(key: bytes, nonce: bytes, data: bytes, custom: bytes = b"") -> bytes:
    """MonsterSTR-1.0: `data` XOR the keystream for (key, nonce). Encrypts or
    decrypts; never reuse a nonce under one key. Does not authenticate."""
    key, nonce, data, custom = bytes(key), bytes(nonce), bytes(data), bytes(custom)
    if USING_NATIVE_MODES:
        out = ctypes.create_string_buffer(max(len(data), 1))
        _rc(_LIB.monstercore_stream_xor(key, len(key), custom, len(custom), nonce,  # type: ignore[union-attr]
                                        len(nonce), data, len(data), out), "stream_xor")
        return out.raw[:len(data)]
    return _ref().stream_xor(key, nonce, data, custom)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, ad: bytes = b"") -> bytes:
    """MonsterAEAD-1.0: nonce (16) || ciphertext || tag (32)."""
    key, nonce, plaintext, ad = bytes(key), bytes(nonce), bytes(plaintext), bytes(ad)
    if len(nonce) != 16:
        raise ValueError("nonce must be 16 bytes")
    if USING_NATIVE_MODES:
        out = ctypes.create_string_buffer(len(plaintext) + 48)
        _rc(_LIB.monstercore_aead_encrypt(key, len(key), nonce, ad, len(ad), plaintext,  # type: ignore[union-attr]
                                          len(plaintext), out), "aead_encrypt")
        return out.raw
    return _ref().aead_encrypt(key, nonce, plaintext, ad)


def aead_decrypt(key: bytes, packet: bytes, ad: bytes = b"") -> bytes:
    """Verify and decrypt a MonsterAEAD-1.0 packet; raises ValueError if it does
    not authenticate."""
    key, packet, ad = bytes(key), bytes(packet), bytes(ad)
    if len(packet) < 48:
        raise ValueError("packet too short")
    if USING_NATIVE_MODES:
        out = ctypes.create_string_buffer(max(len(packet) - 48, 1))
        _rc(_LIB.monstercore_aead_decrypt(key, len(key), ad, len(ad), packet,  # type: ignore[union-attr]
                                          len(packet), out), "aead_decrypt")
        return out.raw[:len(packet) - 48]
    return _ref().aead_decrypt(key, packet, ad)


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
    print(f"native 521       : {USING_NATIVE_521}")
    print(f"521 hash(b'abc') : {hexdigest_521(b'abc')}")
    print(f"521/32 (b'abc')  : {hexdigest_521(b'abc', 32)}")
    print(f"native modes     : {USING_NATIVE_MODES}")
    print(f"XOF(b'abc', 32)  : {xof(b'abc', 32).hex()}")
