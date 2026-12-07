//! **MonsterHash-521**: the high-security tier. MonsterHash v1.0's sponge,
//! carried to the prime field 𝔽ₚ with p = 2⁵²¹ − 1, the field of NIST P-521.
//!
//! Bit-exact port of the reference `python/mtft/monster_hash_521.py`,
//! following `SPEC-v1.0-521.md` (draft of 7 December 2026). The Lean model
//! `V521.lean` in the monsterhash-LEAN repository computes the same function and
//! checks the same test vectors.
//!
//! * **State**: four words `(a, b, c, d)` of 𝔽ₚ, each nine 64-bit limbs. The
//!   rate is `(a, b)`, the capacity `(c, d)` (1042 bits); the message never
//!   touches the capacity.
//! * **Permutation**: 29 rounds of v1.0's round with 521-bit words, under 29
//!   fixed round keys derived as v1.0's. The first 16 keys have v1.0's
//!   matrices; rotation amounts run from 5 to 516 bits.
//! * **Message**: one `0x01` byte and zero bytes pad it to a multiple of 130
//!   bytes; every 65 bytes form one word (little-endian, below 2⁵²⁰); each
//!   130-byte block is added mod p into `(a, b)`, then the permutation runs.
//! * **Digest**: 64 bytes by default, or 32 as an option: the low L/2 bytes of
//!   `a`, then the low L/2 bytes of `b`, little-endian. The length L sits in the
//!   capacity of the initial state, so the two lengths give unrelated digests.
//!
//! Security claim (`SPEC-v1.0-521.md`): 2²⁵⁶ against collisions, preimages and
//! second preimages with the 64-byte digest, 2¹²⁸ with the 32-byte digest.
//!
//! ## Side channels
//!
//! As in [`crate::v10`]: field arithmetic, the fold's `|x − m|` and the
//! repaired XOR use masks and fixed-length loops, not data-dependent branches.
//! Round keys, matrix entries and rotation amounts are public constants, so
//! code may branch on them. The streaming hasher zeroizes its state and buffer
//! when dropped. This is constant time by construction, not a verified
//! guarantee: check the generated code on each target if you hash secrets.

use zeroize::Zeroize;

use crate::ROUND_CONSTANTS;

/// Limbs per word: 9 × 64 = 576 bits hold a 521-bit word.
const N: usize = 9;
/// A word of 𝔽ₚ: nine 64-bit limbs, little-endian, value below p.
pub type Fe = [u64; N];

/// Bits of the top limb that belong to a 521-bit word.
const TOP: u64 = 0x1FF;
/// The field modulus p = 2⁵²¹ − 1.
pub const P: Fe = [u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, TOP];
/// The fold's centre m = (p − 1)/2 = 2⁵²⁰ − 1.
const MC: Fe = [u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, 0xFF];
const ZERO: Fe = [0; N];

/// Word size in bits.
const W: u32 = 521;
/// Rounds per permutation call.
pub const ROUNDS: usize = 29;
/// Message bytes per rate word: 520 bits, below p.
pub const WORD_BYTES: usize = 65;
/// Message bytes per block.
pub const RATE_BYTES: usize = 2 * WORD_BYTES;
/// The default digest length in bytes.
pub const DIGEST_BYTES: usize = 64;
/// The digest lengths the tier defines.
pub const DIGEST_LENGTHS: [usize; 2] = [32, 64];
/// The domain tag in the capacity: the 15 ASCII bytes of `MonsterHash-521`.
const TAG: &[u8; 15] = b"MonsterHash-521";
const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

// ── Field arithmetic mod 2^521 − 1, branch-free ──────────────────────────

/// All ones if `bit == 1`, zero if `bit == 0`.
#[inline(always)]
fn mask(bit: u64) -> u64 {
    0u64.wrapping_sub(bit)
}

/// `r − p` if `r ≥ p`, else `r`, for `r < 2p`.
#[inline(always)]
fn sub_p_if_ge(r: &Fe) -> Fe {
    let mut t = ZERO;
    let mut borrow = 0u64;
    for i in 0..N {
        let (d1, b1) = r[i].overflowing_sub(P[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        t[i] = d2;
        borrow = (b1 | b2) as u64;
    }
    let keep = mask(borrow); // borrow iff r < p
    let mut out = ZERO;
    for i in 0..N {
        out[i] = (r[i] & keep) | (t[i] & !keep);
    }
    out
}

/// `(a + b) mod p` for `a + b < 2p`.
#[inline(always)]
fn add(a: &Fe, b: &Fe) -> Fe {
    let mut s = ZERO;
    let mut carry = 0u64;
    for i in 0..N {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        s[i] = s2;
        carry = (c1 | c2) as u64;
    }
    sub_p_if_ge(&s)
}

/// `(a − b) mod p` for `a, b < p`: `a + (p − b)`, where `p − b` is the
/// complement of `b` within 521 bits.
#[inline(always)]
fn sub(a: &Fe, b: &Fe) -> Fe {
    let mut nb = ZERO;
    for i in 0..N - 1 {
        nb[i] = !b[i];
    }
    nb[N - 1] = !b[N - 1] & TOP;
    add(a, &nb)
}

/// Split a value below 2^1042 at bit 521 and add the halves (2^521 ≡ 1).
/// Both halves are below 2^521 and their sum is below 2p for every use here.
#[inline(always)]
fn fold_wide(t: &[u64; 2 * N]) -> Fe {
    let mut l = ZERO;
    l[..N - 1].copy_from_slice(&t[..N - 1]);
    l[N - 1] = t[N - 1] & TOP;
    let mut h = ZERO;
    for k in 0..N {
        h[k] = (t[N - 1 + k] >> 9) | (t[N + k] << 55);
    }
    add(&l, &h)
}

/// `a · b mod p` for `a, b < p`: a 1042-bit product from 81 64-bit products,
/// then `H·2^521 + L ≡ H + L`.
#[inline(always)]
fn mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0u64; 2 * N];
    for i in 0..N {
        let mut carry: u128 = 0;
        for j in 0..N {
            let cur = (a[i] as u128) * (b[j] as u128) + (t[i + j] as u128) + carry;
            t[i + j] = cur as u64;
            carry = cur >> 64;
        }
        t[i + N] = carry as u64;
    }
    fold_wide(&t)
}

/// `a · k mod p` for `a < p` and a small public constant `k < 2^32`.
#[inline(always)]
fn mul_small(a: &Fe, k: u64) -> Fe {
    let mut r = ZERO;
    let mut carry: u128 = 0;
    for i in 0..N {
        let cur = (a[i] as u128) * (k as u128) + carry;
        r[i] = cur as u64;
        carry = cur >> 64;
    }
    // r < 2^553 fits in nine limbs; fold the bits above 521 back in.
    let h = r[N - 1] >> 9;
    r[N - 1] &= TOP;
    let mut hv = ZERO;
    hv[0] = h;
    add(&r, &hv)
}

// ── The round ─────────────────────────────────────────────────────────────

/// `|x − m|` on the representative `x ∈ [0, p)`.
#[inline(always)]
fn abs_half(x: &Fe) -> Fe {
    let (mut d, mut e) = (ZERO, ZERO);
    let (mut bd, mut be) = (0u64, 0u64);
    for i in 0..N {
        let (d1, b1) = x[i].overflowing_sub(MC[i]);
        let (d2, b2) = d1.overflowing_sub(bd);
        d[i] = d2;
        bd = (b1 | b2) as u64;
        let (e1, c1) = MC[i].overflowing_sub(x[i]);
        let (e2, c2) = e1.overflowing_sub(be);
        e[i] = e2;
        be = (c1 | c2) as u64;
    }
    let below = mask(bd); // borrow iff x < m
    let mut out = ZERO;
    for i in 0..N {
        out[i] = (d[i] & !below) | (e[i] & below);
    }
    out
}

/// The fold `F(x, y) = (|x−m|² − |y−m|² + x, 2·|x−m|·|y−m| + y) mod p`.
#[inline(always)]
fn fold(x: &Fe, y: &Fe) -> (Fe, Fe) {
    let hx = abs_half(x);
    let hy = abs_half(y);
    let xy = mul(&hx, &hy);
    (add(&sub(&mul(&hx, &hx), &mul(&hy, &hy)), x), add(&add(&xy, &xy), y))
}

/// The repaired XOR: `b ⊕ X`, except that `b` stays in place when `b ⊕ X = p`.
#[inline(always)]
fn xor_repair(b: &Fe, x: &Fe) -> Fe {
    let mut t = ZERO;
    let mut diff = 0u64;
    for i in 0..N {
        t[i] = b[i] ^ x[i];
        diff |= t[i] ^ P[i];
    }
    let nonzero = (diff | diff.wrapping_neg()) >> 63; // 1 iff t ≠ p
    let keep = mask(1 - nonzero);
    let mut out = ZERO;
    for i in 0..N {
        out[i] = (t[i] & !keep) | (b[i] & keep);
    }
    out
}

/// 521-bit left rotation by a public amount `s ∈ [1, 520]`, computed as
/// `x · 2^s mod p` (Theorem A3: the two agree for every `x < p`).
#[inline(always)]
fn rotl(x: &Fe, s: u32) -> Fe {
    let mut w = [0u64; 2 * N];
    let (q, r) = ((s / 64) as usize, s % 64);
    for i in 0..N {
        w[i + q] |= x[i] << r;
        if r != 0 {
            w[i + q + 1] |= x[i] >> (64 - r);
        }
    }
    fold_wide(&w)
}

/// `x · e mod p` for a public matrix entry `e ∈ {0, ±1, ±t}`.
#[inline(always)]
fn mul_entry(x: &Fe, e: i64) -> Fe {
    if e >= 0 {
        mul_small(x, e as u64)
    } else {
        sub(&ZERO, &mul_small(x, e.unsigned_abs()))
    }
}

#[inline(always)]
fn sl2(s: &[Fe; 4], m: &[i64; 4]) -> [Fe; 4] {
    [
        add(&mul_entry(&s[0], m[0]), &mul_entry(&s[1], m[2])),
        add(&mul_entry(&s[0], m[1]), &mul_entry(&s[1], m[3])),
        add(&mul_entry(&s[2], m[0]), &mul_entry(&s[3], m[2])),
        add(&mul_entry(&s[2], m[1]), &mul_entry(&s[3], m[3])),
    ]
}

#[inline(always)]
fn round(s: &[Fe; 4], m: &[i64; 4], shift: u32) -> [Fe; 4] {
    let [mut a, mut b, mut c, mut d] = sl2(s, m);
    for _ in 0..4 {
        let (fx, fy) = fold(&c, &d);
        let (na, nb) = (add(&a, &fx), add(&b, &fy));
        a = c;
        b = d;
        c = na;
        d = nb;
    }
    let (fx, fy) = fold(&b, &d);
    let a2 = add(&add(&a, &mul_small(&c, 196_883)), &fx);
    let b2 = xor_repair(&b, &mul_small(&d, 744));
    let c2 = add(&add(&c, &mul_small(&a2, 143)), &fy);
    let d2 = xor_repair(&d, &mul_small(&b2, 168));
    [rotl(&a2, shift), b2, c2, rotl(&d2, W - shift)]
}

// ── Round keys: fixed, computed at compile time ───────────────────────────

/// Round key `i`: v0.8's `derive_round_key` with the message block set to 0.
const fn round_key(i: usize) -> u64 {
    ROUND_CONSTANTS[i % 13] ^ (i as u64).wrapping_mul(GOLDEN)
}

/// `S^u · T^t` with `u = (rk mod 4) + 1`, `t = ⌊rk/4⌋ mod 2^16 + 1`, as signed
/// entries `[m00, m01, m10, m11]`.
const fn matrix(rk: u64) -> [i64; 4] {
    let t = (((rk >> 2) & 0xFFFF) + 1) as i64;
    match (rk & 3) + 1 {
        1 => [0, -1, 1, t],   // S·T^t   = [[0, −1], [1, t]]
        2 => [-1, -t, 0, -1], // S²·T^t  = [[−1, −t], [0, −1]]
        3 => [0, 1, -1, -t],  // S³·T^t  = [[0, 1], [−1, −t]]
        _ => [1, t, 0, 1],    // S⁴·T^t  = T^t
    }
}

/// Rotation amount of a round, in `[5, 516]`.
const fn shift(rk: u64) -> u32 {
    (((rk >> 18) % 512) + 5) as u32
}

/// The 29 round keys: (SL(2) matrix as signed `[m00, m01, m10, m11]`, rotation amount).
pub const KEYS: [([i64; 4], u32); ROUNDS] = {
    let mut k = [([0i64; 4], 0u32); ROUNDS];
    let mut i = 0;
    while i < ROUNDS {
        let rk = round_key(i);
        k[i] = (matrix(rk), shift(rk));
        i += 1;
    }
    k
};

/// **The MonsterHash-521 permutation** of (𝔽ₚ)⁴: 29 rounds. Words must be below p.
pub fn permute(mut s: [Fe; 4]) -> [Fe; 4] {
    for (m, sh) in KEYS.iter() {
        s = round(&s, m, *sh);
    }
    s
}

// ── The sponge ────────────────────────────────────────────────────────────

/// Little-endian bytes (at most 72) as a word.
#[inline(always)]
fn fe_from_le(b: &[u8]) -> Fe {
    let mut v = ZERO;
    for (j, byte) in b.iter().enumerate() {
        v[j / 8] |= (*byte as u64) << (8 * (j % 8));
    }
    v
}

/// The initial state for a digest of `digest_len` bytes: zero rate; capacity =
/// (tag, digest length).
pub fn iv(digest_len: usize) -> [Fe; 4] {
    let mut l = ZERO;
    l[0] = digest_len as u64;
    [ZERO, ZERO, fe_from_le(TAG), l]
}

#[inline(always)]
fn absorb(s: &mut [Fe; 4], block: &[u8; RATE_BYTES]) {
    s[0] = add(&s[0], &fe_from_le(&block[..WORD_BYTES]));
    s[1] = add(&s[1], &fe_from_le(&block[WORD_BYTES..]));
    *s = permute(*s);
}

/// Streaming MonsterHash-521. Feed bytes with [`update`](Self::update), then
/// call [`finalize`](Self::finalize). State and buffer are zeroized on drop.
pub struct MonsterHash521 {
    state: [Fe; 4],
    buf: [u8; RATE_BYTES],
    len: usize,
    digest_len: usize,
}

impl Default for MonsterHash521 {
    fn default() -> Self {
        Self::new()
    }
}

impl MonsterHash521 {
    /// A hasher for the default 64-byte digest.
    pub fn new() -> Self {
        Self::with_digest_len(DIGEST_BYTES).expect("64 is a valid digest length")
    }

    /// A hasher for a 32- or 64-byte digest; `None` for any other length.
    pub fn with_digest_len(digest_len: usize) -> Option<Self> {
        if !DIGEST_LENGTHS.contains(&digest_len) {
            return None;
        }
        Some(Self { state: iv(digest_len), buf: [0; RATE_BYTES], len: 0, digest_len })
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

    /// Pad (one `0x01`, then zeros to 130 bytes), absorb the last block and
    /// return the digest: the low L/2 bytes of `a`, then of `b`.
    pub fn finalize(mut self) -> Vec<u8> {
        let len = self.len; // always < 130: a full buffer is absorbed at once
        self.buf[len] = 0x01;
        for b in &mut self.buf[len + 1..] {
            *b = 0;
        }
        absorb(&mut self.state, &self.buf);
        let half = self.digest_len / 2;
        let mut out = Vec::with_capacity(self.digest_len);
        for word in &self.state[..2] {
            let mut bytes = [0u8; 8 * N];
            for (i, limb) in word.iter().enumerate() {
                bytes[8 * i..8 * i + 8].copy_from_slice(&limb.to_le_bytes());
            }
            out.extend_from_slice(&bytes[..half]);
            bytes.zeroize();
        }
        out
    }
}

impl Drop for MonsterHash521 {
    fn drop(&mut self) {
        self.state.zeroize();
        self.buf.zeroize();
    }
}

/// **MonsterHash-521** of `data`: the 64-byte digest.
pub fn hash(data: &[u8]) -> [u8; 64] {
    let mut h = MonsterHash521::new();
    h.update(data);
    let mut v = h.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&v);
    v.zeroize();
    out
}

/// **MonsterHash-521** of `data` with the 32-byte option.
pub fn hash32(data: &[u8]) -> [u8; 32] {
    let mut h = MonsterHash521::with_digest_len(32).expect("32 is a valid digest length");
    h.update(data);
    let mut v = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    v.zeroize();
    out
}

/// Lower-case hex of the 64-byte digest.
pub fn hexdigest(data: &[u8]) -> String {
    hash(data).iter().map(|b| format!("{:02x}", b)).collect()
}

/// Lower-case hex of the 32-byte digest.
pub fn hexdigest32(data: &[u8]) -> String {
    hash32(data).iter().map(|b| format!("{:02x}", b)).collect()
}

// ── Tests ─────────────────────────────────────────────────────────────────
// Vectors generated from python/tests/reference_521.json (the Python reference).
#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    /// A word from a hex number such as "0x1f".
    fn fe(h: &str) -> Fe {
        let digits = h.trim_start_matches("0x");
        let mut v = ZERO;
        for (k, c) in digits.chars().rev().enumerate() {
            v[k / 16] |= (c.to_digit(16).unwrap() as u64) << (4 * (k % 16));
        }
        v
    }

    /// splitmix64, for test inputs only
    fn rng(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn word(state: &mut u64) -> Fe {
        let mut v = ZERO;
        for limb in v.iter_mut() {
            *limb = rng(state);
        }
        v[N - 1] &= TOP;
        sub_p_if_ge(&v)
    }

    fn small(x: u64) -> Fe {
        let mut v = ZERO;
        v[0] = x;
        v
    }

    /// `a · b` by double-and-add, using only `add`.
    fn mul_slow(a: &Fe, b: &Fe) -> Fe {
        let (mut r, mut x) = (ZERO, *a);
        for i in 0..N {
            for bit in 0..64 {
                if (b[i] >> bit) & 1 == 1 {
                    r = add(&r, &x);
                }
                x = add(&x, &x);
            }
        }
        r
    }

    /// `x ≥ y` on representatives.
    fn ge(x: &Fe, y: &Fe) -> bool {
        for i in (0..N).rev() {
            if x[i] != y[i] {
                return x[i] > y[i];
            }
        }
        true
    }

    const KEYS_REF: [([i64; 4], u32); 29] = [
        ([1, 64132, 0, 1], 259),
        ([-1, -25413, 0, -1], 161),
        ([-1, -13434, 0, -1], 14),
        ([0, 1, -1, -9923], 462),
        ([0, -1, 1, 20716], 27),
        ([-1, -34724, 0, -1], 175),
        ([1, 8705, 0, 1], 204),
        ([-1, -31435, 0, -1], 515),
        ([1, 55186, 0, 1], 374),
        ([-1, -34271, 0, -1], 472),
        ([-1, -31939, 0, -1], 151),
        ([-1, -17620, 0, -1], 422),
        ([0, -1, 1, 55692], 515),
        ([0, 1, -1, -59848], 337),
        ([0, 1, -1, -19977], 207),
        ([0, -1, 1, 23358], 256),
        ([-1, -2970, 0, -1], 412),
        ([-1, -41896, 0, -1], 421),
        ([0, 1, -1, -45800], 381),
        ([0, 1, -1, -21885], 142),
        ([0, 1, -1, -20360], 333),
        ([0, 1, -1, -9430], 423),
        ([0, 1, -1, -47235], 434),
        ([0, -1, 1, 911], 329),
        ([0, 1, -1, -31125], 24),
        ([-1, -10808, 0, -1], 437),
        ([-1, -56332, 0, -1], 415),
        ([1, 14797, 0, 1], 125),
        ([1, 28385, 0, 1], 170),
    ];

    #[test]
    fn round_keys_match_reference() {
        assert_eq!(KEYS, KEYS_REF);
        for (m, sh) in KEYS.iter() {
            // det M = 1 and the top-right entry is nonzero: the conditions of the Lean theorems
            assert_eq!(m[0] * m[3] - m[1] * m[2], 1);
            assert_ne!(m[1], 0);
            assert!((5..=516).contains(sh));
        }
        for i in 0..ROUNDS {
            for j in 0..i {
                assert_ne!(round_key(i), round_key(j));
            }
        }
    }

    #[test]
    fn iv_matches_reference() {
        assert_eq!(iv(64), [fe("0x0"), fe("0x0"), fe("0x3132352d68736148726574736e6f4d"), fe("0x40")]);
        assert_eq!(iv(32), [fe("0x0"), fe("0x0"), fe("0x3132352d68736148726574736e6f4d"), fe("0x20")]);
    }

    #[test]
    fn permutation_vectors() {
        assert_eq!(permute([fe("0x0"), fe("0x0"), fe("0x0"), fe("0x0")]),
            [fe("0x42acf1e91f274c50ea286b340545b692f49bbd7f84ada4456a6b327f2b75ef31b82f57abfb1e471b2ec2ce0de0b7d967602057e02902f6581430ef8c76387be57"), fe("0x3ef7bb29a41a80d639330a7682dce1c0b26193b9ac4e8d36efc44a821b0db7ef08e42105a430bfcb57a307e0c6323db3ff1bc222335a03e83faad7e442319b2440"), fe("0x509f429fccf365b185a7e9202f9ed78b9bc2c99817312329bf10dd8a0edc497c775b9e621923f53634c3807d448aea5ade89108aeca7538b5c638158c11b133960"), fe("0x5c5209311acf72d4c886f09d4a244c59048f5d7c5ec97a02859e7df59c297fadd050bf840214e86dcd5c884085bc4dc7470ec906ed51e3e7a6bb0f8ba837385fb4")]);
        assert_eq!(permute([fe("0x0"), fe("0x0"), fe("0x3132352d68736148726574736e6f4d"), fe("0x40")]),
            [fe("0x1a3b05a86f337232264188d0b79d82eab180eaeb90b6ff8df7ac49460f8acdcb2526bc05ec3135a7abed55d9e7173a6449faaa39615866167bc40bfcd8ae5b7a15e"), fe("0x1be3547d208ba4f371e7685dea7d24d5886788c58036db60cec875732669540955111ea186fd766718ce0742cc7d2926fdff9791377723382d4de962b61840124c0"), fe("0x95309d9a21c3ea485b5c65d1547af58fd28561e1a1d9a5ba08e15ee3cfd9fdc7382ad9bff24ed576af162dd28f8e29aa9937eee6ef5ce181d075fde0354760dfef"), fe("0x5b9f77f11c9e2425f203b196a6f201c5014f54837e8eb72aeb1e29eb42a0c3a36b775fe942d5ec177a6ee593dc00614861a57ef91a9f60636075909f2a53d904da")]);
    }

    const DIGESTS: [(&str, &str); 9] = [
        ("",
         "b2784f01137509fa94b6ef583daf2f44b93fe8ebc9990c34c1f7c8e8204362bb9a6cd6d1390c5fe1a928b708ba8e72492a37c956c14915d2a52b5d5e6204bd74"),
        ("616263",
         "49955e8a861d75fd7b056db99f53631e66da8d9db2cd54c6355626e6b405d6efcdbc61aa43e5362bd96e967d1c437a59341534a4e5ab13652787579a63314292"),
        ("4d6f6e7374657248617368",
         "342b134950e5dd0938805d48b3ee74843c0a79ebe1d3635621c4b5ecc3cf36cd626bfb6367ac99041a00657fb296f877154ed3f45c3270a9a5c5e9a77d493dae"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80",
         "ace8ab4c382f89b0948494df1ba3db38c613294359f0772d8af72f544a18c9371ed368263f3a96167ec9cd3f1681ef1d2d1ffccb55bfc1f7a46a05b86a75204c"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081",
         "adc4467e5fbe44b14600c0502cd783dfef0d996d9efcc8f0d4cd1e3271be7f706c15236b2262618d5797c90aa0c334a350b907cf2b0a6eb2dd503fb3a0741489"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182",
         "294263979ddb2840952ee5b2086eae15d0043f94b70e8a0b921bac6b666d8213ded5707096cd55e032818102775700bb3121ce1d666a1def9400d05b7106aeb7"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00010203",
         "7629b18a259378532c98a6b33f33c96a05a78cfbd6fa933bc488360e05524f5fc8d25b30e195d6418b82d5599f0b11930efb099f222d575e348728ed3c9aa7e8"),
        ("54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
         "6428f9c7470f350485ba93bc87f47c9da46106ec9dc07d242039e742e383adb75418e8fad3d3cf2f29186284e3277971a1500844e4b68911a7a5d2706817afd9"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fa000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fa000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fa000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6",
         "b6017e74c70f9e1c10c29ccb29fde37414b40b10e779847b804d3e72fe09cd3ab1d3671040de93ee78c9991c89070a80576d50ed35510adfd71c156866e5bf4a"),
    ];

    const DIGESTS32: [(&str, &str); 9] = [
        ("",
         "91b9ff9d04b369982a1e1a2e11cbf16e3230616af4be7a2e178019aec46e2656"),
        ("616263",
         "c7772ac9d34ca8eb674da83eeebb801c1edf76cfea6da9772108a74eae79daff"),
        ("4d6f6e7374657248617368",
         "a6b493e0c85c5114265e59692d2ff6df2381af7562bc695bdd68701c52a0777c"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80",
         "bd978eb37148d41a492a143980bce944d06470646082f288ba4c23213d4a9d9b"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081",
         "a6cf88aa4981cb014ef613f8e451f4f29a1699b5cd4d0c2359bcb13a1c15bea7"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182",
         "7b9f174c448a5c08537b19a208e80f8e4a50c1676e9a16a17fdb99253d599829"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00010203",
         "357553a3ee0afb66d3fe5c016e4eae20160f3e33b9389db146a88bc622bd55eb"),
        ("54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
         "c1614d46db572c638ea95e820adea545dfd5d14e2934d94b79b584cd8a44da16"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fa000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fa000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fa000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6",
         "e6cee1603ca23f3a8350f7faae38a4369da94d06c94ce6968e6c1112fe388678"),
    ];

    #[test]
    fn digest_vectors() {
        for (msg, digest) in DIGESTS.iter() {
            assert_eq!(hex(&hash(&unhex(msg))), *digest);
        }
        for (msg, digest) in DIGESTS32.iter() {
            assert_eq!(hex(&hash32(&unhex(msg))), *digest);
        }
        assert_eq!(hexdigest(b"abc"), DIGESTS[1].1);
        assert_eq!(hexdigest32(b"abc"), DIGESTS32[1].1);
    }

    #[test]
    fn field_arithmetic_matches_slow_reference() {
        let mut edge: Vec<Fe> = vec![ZERO, small(1), small(2), MC, add(&MC, &small(1)), sub(&ZERO, &small(1)), sub(&ZERO, &small(2))];
        let mut top = ZERO;
        top[N - 1] = 0x100; // 2^520
        edge.push(top);
        edge.push(small(u64::MAX));
        let mut st = 1u64;
        for _ in 0..40 {
            edge.push(word(&mut st));
        }
        for a in &edge {
            assert_eq!(add(a, &sub(&ZERO, a)), ZERO);
            assert_eq!(sub(&add(a, &small(5)), &small(5)), *a);
            for b in edge.iter().take(12) {
                assert_eq!(mul(a, b), mul_slow(a, b));
                assert_eq!(mul(a, b), mul(b, a));
            }
        }
        for _ in 0..200 {
            let (a, b, c) = (word(&mut st), word(&mut st), word(&mut st));
            assert_eq!(mul(&a, &add(&b, &c)), add(&mul(&a, &b), &mul(&a, &c)));
            let k = rng(&mut st) % 200_000;
            assert_eq!(mul_small(&a, k), mul(&a, &small(k)));
        }
        // p − 1 squared is 1
        let m1 = sub(&ZERO, &small(1));
        assert_eq!(mul(&m1, &m1), small(1));
    }

    #[test]
    fn rotation_is_multiplication_by_a_power_of_two() {
        let mut st = 2u64;
        for _ in 0..300 {
            let x = word(&mut st);
            let s = (rng(&mut st) % 520 + 1) as u32;
            let mut pow = small(1);
            for _ in 0..s {
                pow = add(&pow, &pow);
            }
            assert_eq!(rotl(&x, s), mul(&x, &pow));
        }
    }

    #[test]
    fn branch_free_helpers_match_naive() {
        let mut st = 3u64;
        let mut xs: Vec<Fe> = vec![ZERO, small(1), sub(&MC, &small(1)), MC, add(&MC, &small(1)), sub(&ZERO, &small(1))];
        for _ in 0..2000 {
            xs.push(word(&mut st));
        }
        for x in &xs {
            let naive = if ge(x, &MC) { sub(x, &MC) } else { sub(&MC, x) };
            assert_eq!(abs_half(x), naive);
            let m = word(&mut st);
            let mut t = ZERO;
            for i in 0..N {
                t[i] = x[i] ^ m[i];
            }
            assert_eq!(xor_repair(x, &m), if t == P { *x } else { t });
        }
        // the repair's edge case: b XOR X = p leaves b in place, and the step undoes itself
        let mut big_x = ZERO;
        big_x[3] = 0x1234_5678;
        let mut b = P;
        b[3] ^= 0x1234_5678;
        assert_eq!(xor_repair(&b, &big_x), b);
        assert_eq!(xor_repair(&xor_repair(&small(5), &big_x), &big_x), small(5));
    }

    fn round_inv(s: &[Fe; 4], m: &[i64; 4], shift: u32) -> [Fe; 4] {
        let [a2, b2, c2, d2] = [rotl(&s[0], W - shift), s[1], s[2], rotl(&s[3], shift)];
        let d = xor_repair(&d2, &mul_small(&b2, 168));
        let b = xor_repair(&b2, &mul_small(&d, 744));
        let (fx, fy) = fold(&b, &d);
        let c = sub(&sub(&c2, &mul_small(&a2, 143)), &fy);
        let [mut a, mut b, mut c, mut d] = [sub(&sub(&a2, &mul_small(&c, 196_883)), &fx), b, c, d];
        for _ in 0..4 {
            let (fx, fy) = fold(&a, &b);
            let (na, nb) = (sub(&c, &fx), sub(&d, &fy));
            c = a;
            d = b;
            a = na;
            b = nb;
        }
        let adj = [m[3], -m[1], -m[2], m[0]];
        sl2(&[a, b, c, d], &adj)
    }

    #[test]
    fn permutation_inverts() {
        let mut st = 4u64;
        for _ in 0..20 {
            let s = [word(&mut st), word(&mut st), word(&mut st), word(&mut st)];
            let mut t = permute(s);
            for (m, sh) in KEYS.iter().rev() {
                t = round_inv(&t, m, *sh);
            }
            assert_eq!(t, s);
        }
    }

    #[test]
    fn streaming_matches_one_shot() {
        let msg: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        let whole = hash(&msg);
        for cut in (0..=msg.len()).step_by(7) {
            let mut h = MonsterHash521::new();
            h.update(&msg[..cut]);
            h.update(&msg[cut..]);
            assert_eq!(h.finalize(), whole.to_vec());
        }
        let mut h = MonsterHash521::default();
        for byte in &msg {
            h.update(std::slice::from_ref(byte));
        }
        assert_eq!(h.finalize(), whole.to_vec());
    }

    #[test]
    fn digest_lengths_are_separated() {
        assert!(MonsterHash521::with_digest_len(48).is_none());
        assert!(MonsterHash521::with_digest_len(0).is_none());
        for msg in [&b""[..], b"abc", b"MonsterHash"] {
            assert_ne!(hash32(msg)[..16], hash(msg)[..16]);
        }
    }
}
