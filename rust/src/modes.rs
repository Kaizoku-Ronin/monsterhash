//! **MonsterHash v1.0 modes**: an extendable-output function, a MAC, a KDF and a
//! keystream, all on the v1.0 permutation, plus the MonsterAEAD-1.0 encryption
//! recipe built from them.
//!
//! Bit-exact port of `python/mtft/monster_hash_modes.py`, following the modes
//! proposal of 4 December 2026 (`SPEC-v1.0-modes.md`); the vectors are in
//! `python/tests/reference_modes.json`. Every mode is the v1.0 sponge with its
//! own initial value `(0, 0, TAG, L)`: TAG is the mode's name read little-endian,
//! L the output length in bytes, or 0 for an unbounded output.
//!
//! | mode   | TAG              | L      | absorbs                                  |
//! |--------|------------------|--------|------------------------------------------|
//! | xof    | `MonsterXOF-1.0` | L or 0 | enc(S) ‖ M                               |
//! | mac    | `MonsterMAC-1.0` | L      | keyblock(K) ‖ enc(S) ‖ M                 |
//! | kdf    | `MonsterKDF-1.0` | L      | keyblock(K) ‖ enc(S) ‖ enc(salt) ‖ info  |
//! | stream | `MonsterSTR-1.0` | 0      | keyblock(K) ‖ enc(S) ‖ enc(nonce)        |
//!
//! enc(X) is X's length as 8 bytes little-endian, then X; keyblock(K) is enc(K)
//! followed by zero bytes up to whole 30-byte blocks. S is a customization string
//! chosen by the caller and may be empty. Padding and absorbing are v1.0's. These
//! modes squeeze 30 bytes per permutation call, the low 15 bytes of `a` then of
//! `b`, so no output bit is fixed. The 32-byte hash stays [`crate::v10::hash`].
//!
//! Keys must be at least 16 bytes; use 32. A nonce must never repeat under one
//! key. The modes are branch-free on secret data, like [`crate::v10`]: by
//! construction, not a verified guarantee. Sponges zeroize their state on drop.

use zeroize::Zeroize;

use crate::v10::{add, le15, permute, RATE_BYTES};

pub const TAG_XOF: &[u8] = b"MonsterXOF-1.0";
pub const TAG_MAC: &[u8] = b"MonsterMAC-1.0";
pub const TAG_KDF: &[u8] = b"MonsterKDF-1.0";
pub const TAG_STREAM: &[u8] = b"MonsterSTR-1.0";
/// The shortest key the keyed modes accept. Use 32 bytes.
pub const MIN_KEY_BYTES: usize = 16;
/// MonsterAEAD-1.0's nonce length.
pub const NONCE_BYTES: usize = 16;
/// MonsterAEAD-1.0's tag length.
pub const AEAD_TAG_BYTES: usize = 32;
const AEAD_CUSTOM: &[u8] = b"MonsterAEAD-1.0";
const LOW120: u128 = (1u128 << 120) - 1;

/// Why a mode refused its arguments, or why a packet did not authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeError {
    /// The key is shorter than [`MIN_KEY_BYTES`].
    ShortKey,
    /// An output length of zero bytes was requested.
    ZeroLength,
    /// The AEAD nonce is not [`NONCE_BYTES`] long.
    BadNonce,
    /// The AEAD packet is shorter than nonce and tag.
    ShortPacket,
    /// The AEAD tag did not verify.
    AuthFailed,
    /// `monster_hash` was asked for a size that is not a positive multiple of 8 bits.
    BadOutputBits,
}

impl core::fmt::Display for ModeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            ModeError::ShortKey => "key must be at least 16 bytes",
            ModeError::ZeroLength => "length must be at least 1 byte",
            ModeError::BadNonce => "nonce must be 16 bytes",
            ModeError::ShortPacket => "packet too short",
            ModeError::AuthFailed => "authentication failed",
            ModeError::BadOutputBits => "output_bits must be a positive multiple of 8",
        })
    }
}

impl std::error::Error for ModeError {}

/// The tag read little-endian (at most 15 bytes, so below 2¹²⁰).
fn tag_word(tag: &[u8]) -> u128 {
    let mut v = 0u128;
    for &b in tag.iter().rev() {
        v = (v << 8) | b as u128;
    }
    v
}

/// A v1.0 sponge with its own initial value `(0, 0, tag, length)`: absorb, then
/// squeeze. State and buffers are zeroized on drop.
#[derive(Clone)]
pub struct Sponge {
    state: [u128; 4],
    buf: [u8; RATE_BYTES],
    len: usize,
    squeezing: bool,
    out: [u8; RATE_BYTES],
    out_pos: usize,
}

impl Sponge {
    /// The sponge with initial value `(0, 0, tag, length)`. Tags have at most 15 bytes.
    pub fn new(tag: &[u8], length: u64) -> Self {
        assert!(tag.len() <= 15, "a tag has at most 15 bytes");
        Self {
            state: [0, 0, tag_word(tag), length as u128],
            buf: [0; RATE_BYTES],
            len: 0,
            squeezing: false,
            out: [0; RATE_BYTES],
            out_pos: RATE_BYTES,
        }
    }

    fn block(&mut self) {
        self.state[0] = add(self.state[0], le15(&self.buf[..15]));
        self.state[1] = add(self.state[1], le15(&self.buf[15..]));
        self.state = permute(self.state);
    }

    /// Absorb more input. Panics once squeezing has started.
    pub fn absorb(&mut self, mut data: &[u8]) -> &mut Self {
        assert!(!self.squeezing, "absorb after squeeze");
        while !data.is_empty() {
            let take = (RATE_BYTES - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == RATE_BYTES {
                self.block();
                self.len = 0;
            }
        }
        self
    }

    /// Absorb enc(x): x's length as 8 bytes little-endian, then x.
    fn absorb_enc(&mut self, x: &[u8]) -> &mut Self {
        self.absorb(&(x.len() as u64).to_le_bytes());
        self.absorb(x)
    }

    /// Absorb keyblock(k) into a fresh sponge: enc(k), then zero bytes to a
    /// whole block.
    fn absorb_keyblock(&mut self, k: &[u8]) -> &mut Self {
        debug_assert!(self.len == 0 && !self.squeezing);
        self.absorb_enc(k);
        if self.len != 0 {
            for b in &mut self.buf[self.len..] {
                *b = 0;
            }
            self.block();
            self.len = 0;
        }
        self
    }

    fn emit(&mut self) {
        self.out[..15].copy_from_slice(&(self.state[0] & LOW120).to_le_bytes()[..15]);
        self.out[15..].copy_from_slice(&(self.state[1] & LOW120).to_le_bytes()[..15]);
        self.out_pos = 0;
    }

    fn finish(&mut self) {
        let len = self.len; // always < 30: a full buffer is absorbed at once
        self.buf[len] = 0x01;
        for b in &mut self.buf[len + 1..] {
            *b = 0;
        }
        self.block();
        self.len = 0;
        self.squeezing = true;
        self.emit();
    }

    fn next_byte(&mut self) -> u8 {
        if self.out_pos == RATE_BYTES {
            self.state = permute(self.state);
            self.emit();
        }
        let b = self.out[self.out_pos];
        self.out_pos += 1;
        b
    }

    /// Fill `out` with the next output bytes. The first call finishes absorbing.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.finish();
        }
        for o in out.iter_mut() {
            *o = self.next_byte();
        }
    }

    /// The next `n` output bytes.
    pub fn squeeze_vec(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.squeeze(&mut v);
        v
    }

    /// XOR the next output bytes into `data`: encrypt or decrypt in place.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        if !self.squeezing {
            self.finish();
        }
        for d in data.iter_mut() {
            *d ^= self.next_byte();
        }
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        self.state.zeroize();
        self.buf.zeroize();
        self.out.zeroize();
    }
}

fn check_len(length: usize) -> Result<(), ModeError> {
    if length == 0 {
        Err(ModeError::ZeroLength)
    } else {
        Ok(())
    }
}

fn keyed(tag: &[u8], key: &[u8], length: u64) -> Result<Sponge, ModeError> {
    if key.len() < MIN_KEY_BYTES {
        return Err(ModeError::ShortKey);
    }
    let mut s = Sponge::new(tag, length);
    s.absorb_keyblock(key);
    Ok(s)
}

/// Equality of two byte strings without data-dependent branches.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// **MonsterXOF-1.0** with a fixed output length. Outputs of different lengths
/// are unrelated: the 32-byte output is not a prefix of the 64-byte one.
pub fn xof(data: &[u8], length: usize, custom: &[u8]) -> Result<Vec<u8>, ModeError> {
    check_len(length)?;
    let mut s = Sponge::new(TAG_XOF, length as u64);
    s.absorb_enc(custom).absorb(data);
    Ok(s.squeeze_vec(length))
}

/// **MonsterXOF-1.0** unbounded (L = 0): squeeze as much as needed; shorter
/// outputs are prefixes of longer ones.
pub fn xof_reader(data: &[u8], custom: &[u8]) -> Sponge {
    let mut s = Sponge::new(TAG_XOF, 0);
    s.absorb_enc(custom).absorb(data);
    s
}

/// **MonsterMAC-1.0**. The state after the key and customization string is
/// computed once, so each tag costs only the message's blocks.
#[derive(Clone)]
pub struct Mac {
    base: Sponge,
    length: usize,
}

impl Mac {
    pub fn new(key: &[u8], length: usize, custom: &[u8]) -> Result<Self, ModeError> {
        check_len(length)?;
        let mut base = keyed(TAG_MAC, key, length as u64)?;
        base.absorb_enc(custom);
        Ok(Self { base, length })
    }

    /// The tag of `msg`.
    pub fn tag(&self, msg: &[u8]) -> Vec<u8> {
        let mut s = self.base.clone();
        s.absorb(msg);
        s.squeeze_vec(self.length)
    }

    /// Whether `tag` is the tag of `msg`, compared without data-dependent branches.
    pub fn verify(&self, msg: &[u8], tag: &[u8]) -> bool {
        ct_eq(&self.tag(msg), tag)
    }
}

/// **MonsterMAC-1.0** in one call.
pub fn mac(key: &[u8], msg: &[u8], length: usize, custom: &[u8]) -> Result<Vec<u8>, ModeError> {
    Ok(Mac::new(key, length, custom)?.tag(msg))
}

/// **MonsterKDF-1.0**: `length` bytes of key material from a key (not a
/// password: run passwords through a password hash such as Argon2id first).
pub fn kdf(
    key: &[u8],
    info: &[u8],
    length: usize,
    custom: &[u8],
    salt: &[u8],
) -> Result<Vec<u8>, ModeError> {
    check_len(length)?;
    let mut s = keyed(TAG_KDF, key, length as u64)?;
    s.absorb_enc(custom).absorb_enc(salt).absorb(info);
    Ok(s.squeeze_vec(length))
}

/// **MonsterSTR-1.0**: the keystream for `(key, nonce)`, as a sponge to squeeze
/// or to [`apply_keystream`](Sponge::apply_keystream) with.
pub fn stream_reader(key: &[u8], nonce: &[u8], custom: &[u8]) -> Result<Sponge, ModeError> {
    let mut s = keyed(TAG_STREAM, key, 0)?;
    s.absorb_enc(custom).absorb_enc(nonce);
    Ok(s)
}

/// The first `length` keystream bytes for `(key, nonce)`.
pub fn stream(key: &[u8], nonce: &[u8], length: usize, custom: &[u8]) -> Result<Vec<u8>, ModeError> {
    Ok(stream_reader(key, nonce, custom)?.squeeze_vec(length))
}

/// `data` XOR the keystream for `(key, nonce)`: encrypts or decrypts. Never reuse
/// a nonce under one key. This alone does not authenticate; see [`aead_encrypt`].
pub fn stream_xor(key: &[u8], nonce: &[u8], data: &[u8], custom: &[u8]) -> Result<Vec<u8>, ModeError> {
    let mut out = data.to_vec();
    stream_reader(key, nonce, custom)?.apply_keystream(&mut out);
    Ok(out)
}

fn aead_keys(key: &[u8]) -> Result<(Vec<u8>, Vec<u8>), ModeError> {
    Ok((kdf(key, b"enc", 32, AEAD_CUSTOM, b"")?, kdf(key, b"mac", 32, AEAD_CUSTOM, b"")?))
}

/// MAC(k_mac, enc(nonce) ‖ enc(ad) ‖ ct), 32 bytes, absorbed as a stream.
fn aead_tag(k_mac: &[u8], nonce: &[u8], ad: &[u8], ct: &[u8]) -> Result<Vec<u8>, ModeError> {
    let mut s = keyed(TAG_MAC, k_mac, AEAD_TAG_BYTES as u64)?;
    s.absorb_enc(b"").absorb_enc(nonce).absorb_enc(ad).absorb(ct);
    Ok(s.squeeze_vec(AEAD_TAG_BYTES))
}

/// **MonsterAEAD-1.0** (a product-layer recipe, not a mode): encrypt-then-MAC
/// with k_enc = KDF(key, info `enc`) and k_mac = KDF(key, info `mac`), both with
/// S = `MonsterAEAD-1.0`. Returns nonce (16) ‖ ciphertext ‖ tag (32). A nonce
/// must never repeat under one key.
pub fn aead_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], ad: &[u8]) -> Result<Vec<u8>, ModeError> {
    if nonce.len() != NONCE_BYTES {
        return Err(ModeError::BadNonce);
    }
    let (mut k_enc, mut k_mac) = aead_keys(key)?;
    let mut out = Vec::with_capacity(NONCE_BYTES + plaintext.len() + AEAD_TAG_BYTES);
    out.extend_from_slice(nonce);
    out.extend_from_slice(plaintext);
    stream_reader(&k_enc, nonce, b"")?.apply_keystream(&mut out[NONCE_BYTES..]);
    let tag = aead_tag(&k_mac, nonce, ad, &out[NONCE_BYTES..])?;
    out.extend_from_slice(&tag);
    k_enc.zeroize();
    k_mac.zeroize();
    Ok(out)
}

/// Verify and decrypt a MonsterAEAD-1.0 packet. Nothing is decrypted unless the
/// tag verifies.
pub fn aead_decrypt(key: &[u8], packet: &[u8], ad: &[u8]) -> Result<Vec<u8>, ModeError> {
    if packet.len() < NONCE_BYTES + AEAD_TAG_BYTES {
        return Err(ModeError::ShortPacket);
    }
    let (nonce, rest) = packet.split_at(NONCE_BYTES);
    let (ct, tag) = rest.split_at(rest.len() - AEAD_TAG_BYTES);
    let (mut k_enc, mut k_mac) = aead_keys(key)?;
    let ok = ct_eq(&aead_tag(&k_mac, nonce, ad, ct)?, tag);
    k_mac.zeroize();
    if !ok {
        k_enc.zeroize();
        return Err(ModeError::AuthFailed);
    }
    let mut pt = ct.to_vec();
    stream_reader(&k_enc, nonce, b"")?.apply_keystream(&mut pt);
    k_enc.zeroize();
    Ok(pt)
}

/// The products' `monster_hash(data, output_bits)`: 256 gives the 32-byte v1.0
/// hash; any other positive multiple of 8 gives MonsterXOF-1.0 at that length,
/// so 512 gives 64 uniform bytes. Anything else is an error; there is no fallback.
pub fn monster_hash(data: &[u8], output_bits: usize) -> Result<Vec<u8>, ModeError> {
    if output_bits == 256 {
        return Ok(crate::v10::hash(data).to_vec());
    }
    if output_bits == 0 || output_bits % 8 != 0 {
        return Err(ModeError::BadOutputBits);
    }
    xof(data, output_bits / 8, b"")
}

// ── Tests ─────────────────────────────────────────────────────────────────
// Vectors from python/tests/reference_modes.json (the Python reference).
#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn key() -> Vec<u8> {
        h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    }
    #[test]
    fn xof_vectors() {
        assert_eq!(xof(&h(""), 20, b"").unwrap(), h("fe93ce5ce9db6da749d46bf1994142574deaebd8"));
        assert_eq!(xof(&h(""), 32, b"").unwrap(), h("fb1ab96040416cf11fc9d71fa8eef4b5dc95f9601ba1a75fe338aacca0eba9a2"));
        assert_eq!(xof(&h(""), 64, b"").unwrap(), h("1475e71c6c57ba56acee71d622e22258561844d14d2e2e0759116cef5f27e5d4988c43ce20e1263ecceefc8fe5b18a44086dacb3af992441aa23f3babf8cf87c"));
        assert_eq!(xof(&h("616263"), 20, b"").unwrap(), h("fdb2cfbb04190c8f043adf43e7d28ea5c4ea3d0a"));
        assert_eq!(xof(&h("616263"), 32, b"").unwrap(), h("f28c5adb646742d6809cf950c5eab7a17f14b137c386535589d81339aedd662f"));
        assert_eq!(xof(&h("616263"), 64, b"").unwrap(), h("86ecd42366b50265795227c0fee715cd0c5f5a97b68a8bda3e1084025ebf8ed99e92b91c2f309597ff74fbf76c17e8d06f8b5e5d957e3a5ae6ef3cdd0fb438b8"));
        assert_eq!(xof(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"), 20, b"").unwrap(), h("1af571e2fc53a4bf801372e7bfc42b3d81949024"));
        assert_eq!(xof(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"), 32, b"").unwrap(), h("c1fc4774b1eefc0198a2a95efd6a07bf35f419471020cb3c134de250fb5cd29b"));
        assert_eq!(xof(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"), 64, b"").unwrap(), h("158e5e0f6d358352bcd88849bdec60843bda90ed1763e5fda87a005946765f6ebf5dc66f0425fbed19a818340e2ed41e2721c521ab1f813c482de641fb25118a"));
        assert_eq!(xof(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"), 20, b"").unwrap(), h("f43ff6cdc86f9ea88226dbe1a15f0dcad6b5ceb2"));
        assert_eq!(xof(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"), 32, b"").unwrap(), h("baedcd9ae97f637f62079ea1fd644dc59e2abc4a30668e669280f69dae82b86f"));
        assert_eq!(xof(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"), 64, b"").unwrap(), h("8e156ca3eb5d18a8f50b1b95b518462f56a5b4867bc88d593734580ba60dd02874f3926490c7628f37641c2738b1f0dd257e38422fe9738866d28d7d72e4a331"));
        assert_eq!(xof(&h("54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67"), 20, b"").unwrap(), h("bdffe310f719ee3b3b45fda7b52c4dc02a36df13"));
        assert_eq!(xof(&h("54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67"), 32, b"").unwrap(), h("ac99bf832fab872f361a4423992458a352b25523bacb0ee7ed313b456edd7d87"));
        assert_eq!(xof(&h("54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67"), 64, b"").unwrap(), h("3aa6d9a80aa7b7bb4190dff3ed104a40048df03b327df3e9541da367b0fae6ff248badd06f42488c62434ad8134a05c549caf5675d0550f50e3cc4cccfb0a937"));
        assert_eq!(xof(&h("616263"), 32, b"MoonBeam").unwrap(), h("f9c0a887755b3d2031066ae2dac29cd14e9df560c73ae5e3e043de06e09f25b5"));
    }
    #[test]
    fn xof_unbounded_vectors() {
        assert_eq!(xof_reader(&h(""), b"").squeeze_vec(64), h("4e712b4e0e843cf854e591fafb2d3945fbd7a5f3678e22606db19b63339147b10dcde2bfaaf9e510bcaa58bf1ab02c9125d3c81355b40335ccccdcbb726cef0c"));
        assert_eq!(xof_reader(&h("616263"), b"").squeeze_vec(64), h("0d2666b2fd2ae4729e5373dfca3d567d2813092b9fba45f2ae0b2b045e60020221e846e6d870bddaa386e3494e3c89f5044e27454a51429b88c4d9556f523aef"));
        assert_eq!(xof_reader(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"), b"").squeeze_vec(64), h("27b307d460edf132b15c96221d64263835c5b465f7d4ddb84a84c78698e9401f262e2dce2fe80409cf93338f865aa13c98c5fc61e80f691615496d891308912f"));
        assert_eq!(xof_reader(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"), b"").squeeze_vec(64), h("0c23aef1b72bf696db3b96463a1259ccd1eaea271b28d6d55d53f902c70042a76275368041eac1b28eb183d7dfd4fa657ee124fad516db43e098f22407db96e3"));
        assert_eq!(xof_reader(&h("54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67"), b"").squeeze_vec(64), h("7151ffc35df1a010568e1ef2168f58b02a8a19eb9ac60933fd3ab15afbe19ede999f89cf3a8b40eaaf5e2d763592e4c79a4f76b47f4b661557ea93c9160c1ec2"));
    }
    #[test]
    fn mac_vectors() {
        assert_eq!(mac(&key(), &h(""), 32, b"MonsterShield").unwrap(), h("dc43e15bf26a9f078cbe7839d5233cb325b4c057cffc46f45a11fa732bb72833"));
        assert_eq!(mac(&key(), &h("616263"), 32, b"MonsterShield").unwrap(), h("7965773713c91a990d428666f1a145b7c97ee715133cf841ebbaebdf352b58d8"));
        assert_eq!(mac(&key(), &h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"), 32, b"MonsterShield").unwrap(), h("e4524fbd886a242047a44d5b1c18be7c5088765ba1f1f13d6c00eb0578461613"));
        assert_eq!(mac(&key(), &h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"), 32, b"MonsterShield").unwrap(), h("9e1310a288c2b3d2668df732885e178c4e5b281a71383fb9ecb821e4583ae56d"));
        assert_eq!(mac(&key(), &h("54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67"), 32, b"MonsterShield").unwrap(), h("43332e63546cf8f1918e950a811474be6207f89a156323291916c09e8ff5342d"));
    }
    #[test]
    fn kdf_vectors() {
        assert_eq!(kdf(&key(), b"", 32, b"", b"").unwrap(), h("92fda86e41742b9342392d021e57d43119dfdf3aeabd4f0c76a7b781e6685bf3"));
        assert_eq!(kdf(&key(), b"session", 32, b"", b"salt").unwrap(), h("5526df12bc407d10afb241c6a3016ef8f97b1b5224d402e0bd064fda30a1a77b"));
        assert_eq!(kdf(&key(), b"session", 64, b"", b"salt").unwrap(), h("882e438215664824aad88c1bef02111cf3246f7b00660e522352ba41520d21704581463536dda8f840c99510764114b819b56d1e5c10038b0354748247a89c6d"));
    }
    #[test]
    fn stream_vectors() {
        assert_eq!(stream(&key(), &h(""), 64, b"").unwrap(), h("9a7353e34608c656abd8c365ebe3e7c28c56bfe04f0814218de81cf201d10cd8bc2cc52121ed976649c6995b963b0e2b6c44d07d2a88cf11fb7e8f3fc7cc33d1"));
        assert_eq!(stream(&key(), &h("00000000000000000000000000000000"), 64, b"").unwrap(), h("c66ba47811057029a0d81b4f2864709a8fc3392eb72f2c1b032b225fc1add8deaef425d1b0d68e98112a8a28d4d195e89cef8e20e662c77e35f8d5672e8dec58"));
    }
    #[test]
    fn shim_vectors() {
        assert_eq!(monster_hash(&h(""), 512).unwrap(), h("1475e71c6c57ba56acee71d622e22258561844d14d2e2e0759116cef5f27e5d4988c43ce20e1263ecceefc8fe5b18a44086dacb3af992441aa23f3babf8cf87c"));
        assert_eq!(monster_hash(&h("616263"), 512).unwrap(), h("86ecd42366b50265795227c0fee715cd0c5f5a97b68a8bda3e1084025ebf8ed99e92b91c2f309597ff74fbf76c17e8d06f8b5e5d957e3a5ae6ef3cdd0fb438b8"));
        assert_eq!(monster_hash(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"), 512).unwrap(), h("158e5e0f6d358352bcd88849bdec60843bda90ed1763e5fda87a005946765f6ebf5dc66f0425fbed19a818340e2ed41e2721c521ab1f813c482de641fb25118a"));
        assert_eq!(monster_hash(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"), 512).unwrap(), h("8e156ca3eb5d18a8f50b1b95b518462f56a5b4867bc88d593734580ba60dd02874f3926490c7628f37641c2738b1f0dd257e38422fe9738866d28d7d72e4a331"));
        assert_eq!(monster_hash(&h("54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67"), 512).unwrap(), h("3aa6d9a80aa7b7bb4190dff3ed104a40048df03b327df3e9541da367b0fae6ff248badd06f42488c62434ad8134a05c549caf5675d0550f50e3cc4cccfb0a937"));
        assert_eq!(monster_hash(b"abc", 256).unwrap(), crate::v10::hash(b"abc").to_vec());
        assert_eq!(monster_hash(b"abc", 7), Err(ModeError::BadOutputBits));
        assert_eq!(monster_hash(b"abc", 0), Err(ModeError::BadOutputBits));
    }
    #[test]
    fn aead_vector_and_tampering() {
        let pkt = aead_encrypt(&key(), &h("000102030405060708090a0b0c0d0e0f"), &h("313936383833206973207468652064696d656e73696f6e206f6620746865204d6f6e73746572277320736d616c6c65737420666169746866756c20726570726573656e746174696f6e"), b"block_height=143").unwrap();
        assert_eq!(pkt, h("000102030405060708090a0b0c0d0e0f84421c3092eb3cff3ca34705847b7acd462e6ad8cd307ae2c07cf8a61fea9e1c1e25b568249877e8dc3825c31890c4ed080afe2db9d4ea87f1d14f47b5c2287e725081f9053af6fea67263f9d4d83a2e07e8a546291b4d5d15fe953784fd17edadf67907f855ce30d2"));
        assert_eq!(aead_decrypt(&key(), &pkt, b"block_height=143").unwrap(), h("313936383833206973207468652064696d656e73696f6e206f6620746865204d6f6e73746572277320736d616c6c65737420666169746866756c20726570726573656e746174696f6e"));
        for i in [0, 16, pkt.len() - 1] {
            let mut bad = pkt.clone();
            bad[i] ^= 0x80;
            assert_eq!(aead_decrypt(&key(), &bad, b"block_height=143"), Err(ModeError::AuthFailed));
        }
        assert_eq!(aead_decrypt(&key(), &pkt, b"other"), Err(ModeError::AuthFailed));
        assert_eq!(aead_decrypt(&key(), &pkt[..47], b""), Err(ModeError::ShortPacket));
        assert_eq!(aead_encrypt(&key(), &[0u8; 15], b"", b""), Err(ModeError::BadNonce));
    }
    #[test]
    fn pieces_prefixes_and_errors() {
        // squeezing in pieces equals squeezing at once; absorbing in pieces too
        let whole = xof_reader(b"pieces", b"").squeeze_vec(200);
        let mut r = xof_reader(b"pieces", b"");
        let mut parts = Vec::new();
        for k in [1usize, 29, 30, 31, 7, 102] {
            parts.extend(r.squeeze_vec(k));
        }
        assert_eq!(whole, parts);
        let msg: Vec<u8> = (0..97u8).collect();
        for cut in [0usize, 1, 29, 30, 31, 60, 97] {
            let mut s = Sponge::new(TAG_XOF, 0);
            s.absorb(&8u64.to_le_bytes()[..0]); // nothing
            s.absorb(&0u64.to_le_bytes()).absorb(&msg[..cut]).absorb(&msg[cut..]);
            assert_eq!(s.squeeze_vec(64), xof_reader(&msg, b"").squeeze_vec(64));
        }
        // fixed lengths are unrelated; unbounded outputs are prefixes
        assert_ne!(xof(b"m", 64, b"").unwrap()[..32], xof(b"m", 32, b"").unwrap()[..]);
        assert_eq!(stream(&[0u8; 32], b"n", 100, b"").unwrap()[..40], stream(&[0u8; 32], b"n", 40, b"").unwrap()[..]);
        // the MAC object equals the one-shot call and rejects a flipped bit
        let m = Mac::new(&key(), 32, b"").unwrap();
        let t = m.tag(b"x");
        assert_eq!(t, mac(&key(), b"x", 32, b"").unwrap());
        assert!(m.verify(b"x", &t));
        let mut t2 = t.clone();
        t2[0] ^= 1;
        assert!(!m.verify(b"x", &t2));
        // stream_xor round-trips
        let pt: Vec<u8> = (0..333u32).map(|i| (i * 7 + 3) as u8).collect();
        let ct = stream_xor(&key(), b"nonce", &pt, b"").unwrap();
        assert_eq!(stream_xor(&key(), b"nonce", &ct, b"").unwrap(), pt);
        // bad arguments are refused
        assert_eq!(mac(&[0u8; 15], b"", 32, b"").err(), Some(ModeError::ShortKey));
        assert_eq!(xof(b"", 0, b"").err(), Some(ModeError::ZeroLength));
        assert_eq!(kdf(&key(), b"", 0, b"", b"").err(), Some(ModeError::ZeroLength));
    }
}
