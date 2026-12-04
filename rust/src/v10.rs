//! **MonsterHash v1.0**: a true sponge over the prime field 𝔽ₚ, p = 2¹²⁷ − 1.
//!
//! Bit-exact port of the reference `python/mtft/monster_hash_v10.py`, following
//! `SPEC-v1.0.md` (MonsterHash v1.0 sponge specification, draft of 3 December
//! 2026). The Lean model `V10.lean` in the monsterhash-LEAN repository computes
//! the same function and checks the same test vectors.
//!
//! * **State**: four words `(a, b, c, d)` of 𝔽ₚ. The rate is `(a, b)`, the
//!   capacity `(c, d)` (254 bits); the message never touches the capacity.
//! * **Permutation**: 16 rounds of v0.8's round with 127-bit words, under 16
//!   fixed round keys derived from v0.8's round constants. No message bit
//!   enters the keys.
//! * **Message**: one `0x01` byte and zero bytes pad it to a multiple of 30
//!   bytes; every 15 bytes form one word (little-endian, below 2¹²⁰); each
//!   30-byte block is added mod p into `(a, b)`, then the permutation runs.
//! * **Digest**: `a` then `b` after the last call, 16 bytes each,
//!   little-endian: 32 bytes carrying 254 bits (bits 127 and 255 are 0).
//!
//! **v1.0 is not compatible with v0.8**: every digest differs. v0.8 stays
//! available as `crate::hash` for data hashed with it.
//!
//! ## Side channels
//!
//! Every operation on data is branch-free: field arithmetic, the fold's
//! `|x − m|` and the repaired XOR use masks, not branches, so the running time
//! does not depend on the message. Round keys and rotation amounts are public
//! constants. The streaming hasher zeroizes its state and buffer when dropped.
//! This is constant time by construction, not a verified guarantee: check the
//! generated code on each target if you hash secrets.

use zeroize::Zeroize;

use crate::ROUND_CONSTANTS;

/// The field modulus p = 2¹²⁷ − 1.
pub const P: u128 = (1u128 << 127) - 1;
/// The fold's centre m = (p − 1)/2 = 2¹²⁶ − 1.
const M: u128 = P >> 1;
/// Rounds per permutation call.
pub const ROUNDS: usize = 16;
/// Message bytes per block: 15 per rate word.
pub const RATE_BYTES: usize = 30;
/// Digest length in bytes.
pub const DIGEST_BYTES: usize = 32;
/// The domain tag in the capacity: the 15 ASCII bytes of `MonsterHash-1.0`.
const TAG: &[u8; 15] = b"MonsterHash-1.0";
const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

// ── Field arithmetic mod 2^127 − 1, branch-free ──────────────────────────

/// All ones if `bit == 1`, zero if `bit == 0`.
#[inline(always)]
fn mask(bit: u128) -> u128 {
    0u128.wrapping_sub(bit)
}

/// `r − p` if `r ≥ p`, else `r`, for `r < 2p`.
#[inline(always)]
fn sub_p_if_ge(r: u128) -> u128 {
    let (t, borrow) = r.overflowing_sub(P);
    let keep = mask(borrow as u128);
    (r & keep) | (t & !keep)
}

/// `x mod p` for any `x < 2^128` (2^127 ≡ 1).
#[inline(always)]
fn reduce(x: u128) -> u128 {
    sub_p_if_ge((x & P) + (x >> 127))
}

#[inline(always)]
pub(crate) fn add(a: u128, b: u128) -> u128 {
    reduce(a + b)
}

#[inline(always)]
fn sub(a: u128, b: u128) -> u128 {
    reduce(a + (P - b))
}

/// `a · b mod p` for `a, b < 2^127`: a 256-bit product from four 64-bit
/// products, then `H·2^127 + L ≡ H + L`.
#[inline(always)]
fn mul(a: u128, b: u128) -> u128 {
    let (a0, a1) = (a as u64 as u128, a >> 64);
    let (b0, b1) = (b as u64 as u128, b >> 64);
    let p00 = a0 * b0;
    let mid = a0 * b1 + a1 * b0 + (p00 >> 64); // < 2^128 since a1, b1 < 2^63
    let lo = (p00 & 0xFFFF_FFFF_FFFF_FFFF) | (mid << 64);
    let hi = a1 * b1 + (mid >> 64);
    reduce((lo & P) + ((hi << 1) | (lo >> 127)))
}

// ── The round ─────────────────────────────────────────────────────────────

/// `|x − m|` on the representative `x ∈ [0, p)`.
#[inline(always)]
fn abs_half(x: u128) -> u128 {
    let (d, borrow) = x.overflowing_sub(M); // borrow iff x < m
    let below = mask(borrow as u128);
    (d & !below) | (M.wrapping_sub(x) & below)
}

/// The fold `F(x, y) = (|x−m|² − |y−m|² + x, 2·|x−m|·|y−m| + y) mod p`.
#[inline(always)]
fn fold(x: u128, y: u128) -> (u128, u128) {
    let hx = abs_half(x);
    let hy = abs_half(y);
    let xy = mul(hx, hy);
    (add(sub(mul(hx, hx), mul(hy, hy)), x), add(add(xy, xy), y))
}

/// The repaired XOR: `b ⊕ X`, except that `b` stays in place when `b ⊕ X = p`.
#[inline(always)]
fn xor_repair(b: u128, x: u128) -> u128 {
    let t = b ^ x;
    let diff = t ^ P;
    let nonzero = (diff | diff.wrapping_neg()) >> 127; // 1 iff t ≠ p
    let keep = mask(1 - nonzero);
    (t & !keep) | (b & keep)
}

/// 127-bit left rotation by `s ∈ [1, 126]`.
#[inline(always)]
fn rotl(x: u128, s: u32) -> u128 {
    ((x << s) | (x >> (127 - s))) & P
}

#[inline(always)]
fn sl2(s: [u128; 4], m: &[u128; 4]) -> [u128; 4] {
    [
        add(mul(s[0], m[0]), mul(s[1], m[2])),
        add(mul(s[0], m[1]), mul(s[1], m[3])),
        add(mul(s[2], m[0]), mul(s[3], m[2])),
        add(mul(s[2], m[1]), mul(s[3], m[3])),
    ]
}

#[inline(always)]
fn round(s: [u128; 4], m: &[u128; 4], shift: u32) -> [u128; 4] {
    let [mut a, mut b, mut c, mut d] = sl2(s, m);
    for _ in 0..4 {
        let (fx, fy) = fold(c, d);
        let (na, nb) = (add(a, fx), add(b, fy));
        a = c;
        b = d;
        c = na;
        d = nb;
    }
    let (fx, fy) = fold(b, d);
    let a2 = add(add(a, mul(c, 196_883)), fx);
    let b2 = xor_repair(b, mul(d, 744));
    let c2 = add(add(c, mul(a2, 143)), fy);
    let d2 = xor_repair(d, mul(b2, 168));
    [rotl(a2, shift), b2, c2, rotl(d2, 127 - shift)]
}

// ── Round keys: fixed, computed at compile time ───────────────────────────

/// Round key `i`: v0.8's `derive_round_key` with the message block set to 0.
const fn round_key(i: usize) -> u64 {
    ROUND_CONSTANTS[i % 13] ^ (i as u64).wrapping_mul(GOLDEN)
}

/// `S^u · T^t mod p` with `u = (rk mod 4) + 1`, `t = ⌊rk/4⌋ mod 2^16 + 1`.
const fn matrix(rk: u64) -> [u128; 4] {
    let t = (((rk >> 2) & 0xFFFF) + 1) as u128;
    match (rk & 3) + 1 {
        1 => [0, P - 1, 1, t],         // S·T^t   = [[0, −1], [1, t]]
        2 => [P - 1, P - t, 0, P - 1], // S²·T^t  = [[−1, −t], [0, −1]]
        3 => [0, 1, P - 1, P - t],     // S³·T^t  = [[0, 1], [−1, −t]]
        _ => [1, t, 0, 1],             // S⁴·T^t  = T^t
    }
}

/// Rotation amount of a round, in `[5, 122]`.
const fn shift(rk: u64) -> u32 {
    (((rk >> 18) % 118) + 5) as u32
}

/// The 16 round keys: (SL(2) matrix as `[m00, m01, m10, m11]`, rotation amount).
pub const KEYS: [([u128; 4], u32); ROUNDS] = {
    let mut k = [([0u128; 4], 0u32); ROUNDS];
    let mut i = 0;
    while i < ROUNDS {
        let rk = round_key(i);
        k[i] = (matrix(rk), shift(rk));
        i += 1;
    }
    k
};

/// **The v1.0 permutation** of (𝔽ₚ)⁴: 16 rounds. Words must be below p.
pub fn permute(mut s: [u128; 4]) -> [u128; 4] {
    for (m, sh) in KEYS.iter() {
        s = round(s, m, *sh);
    }
    s
}

// ── The sponge ────────────────────────────────────────────────────────────

const fn tag_le() -> u128 {
    let mut v = 0u128;
    let mut j = TAG.len();
    while j > 0 {
        j -= 1;
        v = (v << 8) | TAG[j] as u128;
    }
    v
}

/// The initial state: rate zero; capacity = (tag, digest length in bytes).
pub const IV: [u128; 4] = [0, 0, tag_le(), DIGEST_BYTES as u128];

/// Fifteen bytes, little-endian.
#[inline(always)]
pub(crate) fn le15(b: &[u8]) -> u128 {
    let mut v = 0u128;
    for j in (0..15).rev() {
        v = (v << 8) | b[j] as u128;
    }
    v
}

#[inline(always)]
fn absorb(s: &mut [u128; 4], block: &[u8; RATE_BYTES]) {
    s[0] = add(s[0], le15(&block[..15]));
    s[1] = add(s[1], le15(&block[15..]));
    *s = permute(*s);
}

/// Streaming MonsterHash v1.0. Feed bytes with [`update`](Self::update), then
/// call [`finalize`](Self::finalize). State and buffer are zeroized on drop.
pub struct MonsterHashV10 {
    state: [u128; 4],
    buf: [u8; RATE_BYTES],
    len: usize,
}

impl Default for MonsterHashV10 {
    fn default() -> Self {
        Self::new()
    }
}

impl MonsterHashV10 {
    pub fn new() -> Self {
        Self { state: IV, buf: [0; RATE_BYTES], len: 0 }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (RATE_BYTES - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == RATE_BYTES {
                absorb(&mut self.state, &self.buf);
                self.len = 0;
            }
        }
    }

    /// Pad (one `0x01`, then zeros to 30 bytes), absorb the last block and
    /// return the 32-byte digest.
    pub fn finalize(mut self) -> [u8; DIGEST_BYTES] {
        let len = self.len; // always < 30: a full buffer is absorbed at once
        self.buf[len] = 0x01;
        for b in &mut self.buf[len + 1..] {
            *b = 0;
        }
        absorb(&mut self.state, &self.buf);
        let mut out = [0u8; DIGEST_BYTES];
        out[..16].copy_from_slice(&self.state[0].to_le_bytes());
        out[16..].copy_from_slice(&self.state[1].to_le_bytes());
        out
    }
}

impl Drop for MonsterHashV10 {
    fn drop(&mut self) {
        self.state.zeroize();
        self.buf.zeroize();
    }
}

/// **MonsterHash v1.0** of `data`: the 32-byte digest.
pub fn hash(data: &[u8]) -> [u8; DIGEST_BYTES] {
    let mut h = MonsterHashV10::new();
    h.update(data);
    h.finalize()
}

/// Lower-case hex digest.
pub fn hexdigest(data: &[u8]) -> String {
    hash(data).iter().map(|b| format!("{:02x}", b)).collect()
}

// ── Tests ─────────────────────────────────────────────────────────────────
// Vectors generated from python/tests/reference_v10.json (the Python reference).
#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    /// splitmix64, for test inputs only
    fn rng(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn word(state: &mut u64) -> u128 {
        (((rng(state) as u128) << 64) | rng(state) as u128) % P
    }

    fn mul_slow(a: u128, b: u128) -> u128 {
        let (mut r, mut x, mut y) = (0u128, a % P, b);
        while y > 0 {
            if y & 1 == 1 {
                r = (r + x) % P;
            }
            x = (x + x) % P;
            y >>= 1;
        }
        r
    }

    const KEYS_REF: [([u128; 4], u32); 16] = [
        ([0x00000000000000000000000000000001, 0x0000000000000000000000000000fa84, 0x00000000000000000000000000000000, 0x00000000000000000000000000000001], 99),
        ([0x7ffffffffffffffffffffffffffffffe, 0x7fffffffffffffffffffffffffff9cba, 0x00000000000000000000000000000000, 0x7ffffffffffffffffffffffffffffffe], 35),
        ([0x7ffffffffffffffffffffffffffffffe, 0x7fffffffffffffffffffffffffffcb85, 0x00000000000000000000000000000000, 0x7ffffffffffffffffffffffffffffffe], 46),
        ([0x00000000000000000000000000000000, 0x00000000000000000000000000000001, 0x7ffffffffffffffffffffffffffffffe, 0x7fffffffffffffffffffffffffffd93c], 36),
        ([0x00000000000000000000000000000000, 0x7ffffffffffffffffffffffffffffffe, 0x00000000000000000000000000000001, 0x000000000000000000000000000050ec], 47),
        ([0x7ffffffffffffffffffffffffffffffe, 0x7fffffffffffffffffffffffffff785b, 0x00000000000000000000000000000000, 0x7ffffffffffffffffffffffffffffffe], 77),
        ([0x00000000000000000000000000000001, 0x00000000000000000000000000002201, 0x00000000000000000000000000000000, 0x00000000000000000000000000000001], 42),
        ([0x7ffffffffffffffffffffffffffffffe, 0x7fffffffffffffffffffffffffff8534, 0x00000000000000000000000000000000, 0x7ffffffffffffffffffffffffffffffe], 65),
        ([0x00000000000000000000000000000001, 0x0000000000000000000000000000d792, 0x00000000000000000000000000000000, 0x00000000000000000000000000000001], 60),
        ([0x7ffffffffffffffffffffffffffffffe, 0x7fffffffffffffffffffffffffff7a20, 0x00000000000000000000000000000000, 0x7ffffffffffffffffffffffffffffffe], 58),
        ([0x7ffffffffffffffffffffffffffffffe, 0x7fffffffffffffffffffffffffff833c, 0x00000000000000000000000000000000, 0x7ffffffffffffffffffffffffffffffe], 49),
        ([0x7ffffffffffffffffffffffffffffffe, 0x7fffffffffffffffffffffffffffbb2b, 0x00000000000000000000000000000000, 0x7ffffffffffffffffffffffffffffffe], 92),
        ([0x00000000000000000000000000000000, 0x7ffffffffffffffffffffffffffffffe, 0x00000000000000000000000000000001, 0x0000000000000000000000000000d98c], 99),
        ([0x00000000000000000000000000000000, 0x00000000000000000000000000000001, 0x7ffffffffffffffffffffffffffffffe, 0x7fffffffffffffffffffffffffff1637], 77),
        ([0x00000000000000000000000000000000, 0x00000000000000000000000000000001, 0x7ffffffffffffffffffffffffffffffe, 0x7fffffffffffffffffffffffffffb1f6], 117),
        ([0x00000000000000000000000000000000, 0x7ffffffffffffffffffffffffffffffe, 0x00000000000000000000000000000001, 0x00000000000000000000000000005b3e], 24),
    ];

    #[test]
    fn round_keys_match_reference() {
        assert_eq!(KEYS, KEYS_REF);
        for (m, _) in KEYS.iter() {
            // det M = 1 and the top-right entry is nonzero: the conditions of the Lean theorems
            assert_eq!(sub(mul(m[0], m[3]), mul(m[1], m[2])), 1);
            assert_ne!(m[1], 0);
        }
    }

    #[test]
    fn iv_matches_reference() {
        assert_eq!(IV, [0x00000000000000000000000000000000, 0x00000000000000000000000000000000, 0x00302e312d68736148726574736e6f4d, 0x00000000000000000000000000000020]);
    }

    #[test]
    fn permutation_vectors() {
        assert_eq!(permute([0x00000000000000000000000000000000, 0x00000000000000000000000000000000, 0x00000000000000000000000000000000, 0x00000000000000000000000000000000]),
            [0x7dbdd8a4cee9d9b3e0d6004b0de3b15b, 0x01c318581687fe2e680ee347748900a0, 0x770687ab67ececa5b89722a8ef5db9ce, 0x7aa076feae60fbf58d927448c1478110]);
        assert_eq!(permute([0x00000000000000000000000000000000, 0x00000000000000000000000000000000, 0x00302e312d68736148726574736e6f4d, 0x00000000000000000000000000000020]),
            [0x7b87a510f83a07c65323c6b1dbb63a7b, 0x42ab191d261ba8653d1d1000769bb206, 0x644ecc9e9958cf3f4784c380676cd748, 0x5e23d281a6fe98a38828d3eb79d7f59e]);
    }

    const DIGESTS: [(&str, &str); 9] = [
        ("",
         "51d7d288795df9bd4649a3204ef7942165c8946538bdb68ceecdd84685dada42"),
        ("616263",
         "91493b8242248b5c9b0af6f9f97a6723c677105b64b340c3fba6be38f8f0ec51"),
        ("4d6f6e7374657248617368",
         "3b4c46e50b3e2c52896a4bfee0dc4d1be180062066ff3dbe04d2eb67681afd5d"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c",
         "5fecb88c79bf2ecf7bdc6cc9d7702806d0ad683ceb6ba375c7e15b4d9e8ab675"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d",
         "0a76762ca969489047c929f7f9266e01093a12d4843e8a835e75fe000e666c64"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
         "5cd83d8dfa9769bf28a45f51a931d929f5002e7b7bb00b6d13e5f2fc393a3302"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b",
         "e70c51c494c196ee52f983060538704318922a61ca1ad30d0e74c6385650fe43"),
        ("54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
         "addb1e09ee346837279cfc3adf06117706776158b672f67efe7f5631e45d3d51"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fa000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fa000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fa000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6",
         "da221fa9a98d50d1fa37c6215e93343ca0066d6350a5ba559a5f43a6f786e377"),
    ];

    #[test]
    fn digest_vectors() {
        for (msg, digest) in DIGESTS.iter() {
            assert_eq!(hex(&hash(&unhex(msg))), *digest);
        }
        assert_eq!(hexdigest(b"abc"), DIGESTS[1].1);
    }

    #[test]
    fn field_mul_matches_slow_reference() {
        let edge = [0u128, 1, 2, M, M + 1, P - 1, P - 2, 1u128 << 126, (1u128 << 64) - 1, 1u128 << 64];
        for &a in &edge {
            for &b in &edge {
                assert_eq!(mul(a, b), mul_slow(a, b));
                assert_eq!(add(a, b), (a + b) % P);
                assert_eq!(sub(a, b), (a + P - b) % P);
            }
        }
        let mut st = 1u64;
        for _ in 0..2000 {
            let (a, b) = (word(&mut st), word(&mut st));
            assert_eq!(mul(a, b), mul_slow(a, b));
        }
    }

    #[test]
    fn branch_free_helpers_match_naive() {
        let mut st = 2u64;
        let mut xs: Vec<u128> = vec![0, 1, M - 1, M, M + 1, P - 1];
        for _ in 0..2000 {
            xs.push(word(&mut st));
        }
        for &x in &xs {
            assert_eq!(abs_half(x), if x >= M { x - M } else { M - x });
            let mask_word = word(&mut st);
            let t = x ^ mask_word;
            assert_eq!(xor_repair(x, mask_word), if t == P { x } else { t });
        }
        // the repair's edge case: b XOR X = p leaves b in place, and the step undoes itself
        let big_x = 0x1234_5678u128 << 80;
        let b = P ^ big_x;
        assert_eq!(xor_repair(b, big_x), b);
        assert_eq!(xor_repair(xor_repair(5, big_x), big_x), 5);
    }

    fn round_inv(s: [u128; 4], m: &[u128; 4], shift: u32) -> [u128; 4] {
        let [a2, b2, c2, d2] = [rotl(s[0], 127 - shift), s[1], s[2], rotl(s[3], shift)];
        let d = xor_repair(d2, mul(b2, 168));
        let b = xor_repair(b2, mul(d, 744));
        let (fx, fy) = fold(b, d);
        let c = sub(sub(c2, mul(a2, 143)), fy);
        let [mut a, mut b, mut c, mut d] = [sub(sub(a2, mul(c, 196_883)), fx), b, c, d];
        for _ in 0..4 {
            let (fx, fy) = fold(a, b);
            let (na, nb) = (sub(c, fx), sub(d, fy));
            c = a;
            d = b;
            a = na;
            b = nb;
        }
        let adj = [m[3], sub(0, m[1]), sub(0, m[2]), m[0]];
        sl2([a, b, c, d], &adj)
    }

    #[test]
    fn permutation_inverts() {
        let mut st = 3u64;
        for _ in 0..200 {
            let s = [word(&mut st), word(&mut st), word(&mut st), word(&mut st)];
            let mut t = permute(s);
            for (m, sh) in KEYS.iter().rev() {
                t = round_inv(t, m, *sh);
            }
            assert_eq!(t, s);
        }
    }

    #[test]
    fn streaming_matches_one_shot() {
        let msg: Vec<u8> = (0..100u32).map(|i| (i * 7 + 3) as u8).collect();
        let whole = hash(&msg);
        for cut in 0..=msg.len() {
            let mut h = MonsterHashV10::new();
            h.update(&msg[..cut]);
            h.update(&msg[cut..]);
            assert_eq!(h.finalize(), whole);
        }
        let mut h = MonsterHashV10::default();
        for byte in &msg {
            h.update(std::slice::from_ref(byte));
        }
        assert_eq!(h.finalize(), whole);
    }

    #[test]
    fn digest_carries_254_bits() {
        let mut st = 4u64;
        for _ in 0..50 {
            let msg: Vec<u8> = (0..(rng(&mut st) % 90)).map(|_| rng(&mut st) as u8).collect();
            let d = hash(&msg);
            assert_eq!(d[15] & 0x80, 0);
            assert_eq!(d[31] & 0x80, 0);
        }
    }
}
