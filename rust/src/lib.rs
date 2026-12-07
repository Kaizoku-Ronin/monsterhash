//! MonsterCore — fast, **bit-exact** native port of **MonsterHash**.
//!
//! * [`v10`] — **MonsterHash v1.0**, the true sponge over 2¹²⁷ − 1
//!   (`v10::hash`, the streaming `v10::MonsterHashV10`, C ABI
//!   `monstercore_hash_v10`). Use this for new data.
//! * [`v521`] — **MonsterHash-521**, the high-security tier: the same sponge
//!   over 2⁵²¹ − 1 with 29 rounds and a 64-byte digest, or 32 bytes as an
//!   option (`v521::hash`, `v521::hash32`, the streaming
//!   `v521::MonsterHash521`, C ABI `monstercore_hash_521`).
//! * [`hash`] and `monstercore_hash` — **MonsterHash v0.8**, kept unchanged for
//!   data already hashed with it. The rest of this page describes v0.8.
//!
//! v0.8 is v0.7 with the Feistel-BS round count raised 3 → 4, for the CCA
//! (strong-PRP) Luby–Rackoff margin (see `feistel_bs_step`). v0.7 in turn closed
//! the three findings from the Kimi cryptanalysis (F1 broken permutation, F2
//! linear (a,c) channel, F3 attacker-controlled round keys). This crate
//! reproduces v0.8 byte-for-byte using native 128-bit arithmetic, and zeroizes
//! sensitive intermediates.
//!
//! **v0.8 is NOT bit-compatible with v0.7 or v0.6.** The 4th Feistel round
//! changes every digest. This is an intentional security margin; any data hashed
//! with an earlier version must be re-hashed.
//!
//! ## Bit-exactness contract
//!
//! For every input, `monstercore::hash(data, bits)` returns identical bytes to
//! the Python `MonsterHashV08(bits).digest`. The correctness-critical details:
//!
//! * **Floored modulus.** Python `%` is always non-negative. Signed
//!   intermediates arise from the `S^s·T^t` action matrix and the Burning-Ship
//!   fold `ax*ax - ay*ay`, so reductions use `rem_euclid` semantics (`redm` for
//!   possibly-negative values, `redp` for provably non-negative).
//! * **128-bit intermediates.** `ax*ax ≈ 2^120`, `c*196883 ≈ 2^79`, and the
//!   round-key mix `(mx^my)*GOLDEN ≈ 2^125` all exceed 64 bits.
//! * **Baked round constants** (`round_constants.rs`) avoid reproducing libm.
//! * **Order of reduction inside XOR steps** (`b ^ (d*744 % p)`) matches the
//!   reference: reduce the product first, XOR, then reduce again.

#![allow(clippy::needless_range_loop)]

use zeroize::Zeroize;

include!("round_constants.rs"); // pub const ROUND_CONSTANTS: [u64; 13]

pub mod modes;
pub mod v10;
pub mod v521;

const MODULUS: i128 = (1i128 << 61) - 1;
const OUTPUT_MOD: i128 = (1i128 << 64) - 59;
const MASK61: u128 = (1u128 << 61) - 1;
const HALF: i128 = MODULUS / 2;
const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;
const STRUCTURAL: [u64; 7] = [143, 168, 196883, 1093, 3511, 78, 744];
const ROUNDS: usize = 13;

/// Fast reduction mod M61 for possibly-negative `x` (`|x| < 2^123`),
/// bit-identical to `x.rem_euclid(M61)`. Biases by a multiple of the modulus,
/// then folds 61-bit limbs (`2^61 ≡ 1 mod M61`).
#[inline(always)]
fn redm(x: i128) -> i128 {
    let bias: i128 = MODULUS << 62; // ≡ 0 (mod M61), lifts x above 0 for our range
    let mut v = (x + bias) as u128;
    v = (v & MASK61) + (v >> 61);
    v = (v & MASK61) + (v >> 61);
    v = (v & MASK61) + (v >> 61);
    if v >= MASK61 {
        v -= MASK61;
    }
    v as i128
}

/// Fast reduction mod M61 for provably non-negative `x < 2^123`.
#[inline(always)]
fn redp(x: i128) -> i128 {
    let mut v = x as u128;
    v = (v & MASK61) + (v >> 61);
    v = (v & MASK61) + (v >> 61);
    v = (v & MASK61) + (v >> 61);
    if v >= MASK61 {
        v -= MASK61;
    }
    v as i128
}

// ── SL(2,Z) matrix arithmetic ────────────────────────────────────────────
#[inline(always)]
fn mat_mul(a: [i128; 4], b: [i128; 4]) -> [i128; 4] {
    [
        a[0] * b[0] + a[1] * b[2],
        a[0] * b[1] + a[1] * b[3],
        a[2] * b[0] + a[3] * b[2],
        a[2] * b[1] + a[3] * b[3],
    ]
}

#[inline(always)]
fn mat_mod(m: [i128; 4]) -> [i128; 4] {
    [redm(m[0]), redm(m[1]), redm(m[2]), redm(m[3])]
}

#[inline(always)]
fn s_power(n: i128) -> [i128; 4] {
    match n.rem_euclid(4) {
        0 => [1, 0, 0, 1],
        1 => [0, -1, 1, 0],
        2 => [-1, 0, 0, -1],
        _ => [0, 1, -1, 0],
    }
}

#[inline(always)]
fn t_power(n: i128) -> [i128; 4] {
    [1, n, 0, 1]
}

/// Burning-Ship fold `bs_fold`. Inputs are already in `[0, M61)`.
#[inline(always)]
fn bs_fold(x: i128, y: i128) -> (i128, i128) {
    let ax = (x - HALF).abs();
    let ay = (y - HALF).abs();
    let nx = redm(ax * ax - ay * ay + x); // signed
    let ny = redp(2 * ax * ay + y); // non-negative
    (nx, ny)
}

// ── v0.7 patched pieces ──────────────────────────────────────────────────

/// FIX F1 — four-round Feistel with BS as the round function (v0.8; v0.7 used 3).
/// Bijective by construction regardless of BS injectivity; 4 rounds buys the CCA
/// (strong-PRP) Luby–Rackoff margin, the hedge against BS not being an ideal
/// round function. See cryptanalysis/FEISTEL_BS_SECURITY_MEMO.md. Inputs in `[0, M61)`.
#[inline(always)]
fn feistel_bs_step(a: i128, b: i128, c: i128, d: i128) -> [i128; 4] {
    let (mut lx, mut ly) = (a, b);
    let (mut rx, mut ry) = (c, d);
    for _ in 0..4 {
        let (tx, ty) = bs_fold(rx, ry);
        let nrx = redp(lx + tx); // lx,tx in [0,M61) → sum < 2*M61
        let nry = redp(ly + ty);
        lx = rx;
        ly = ry;
        rx = nrx;
        ry = nry;
    }
    [lx, ly, rx, ry]
}

/// FIX F2 — cross-mix with BS(b,d) as the nonlinear perturbation into (a,c).
/// Mirrors `cross_mix_v07`. Inputs in `[0, M61)`.
#[inline(always)]
fn cross_mix_v07(a: i128, b: i128, c: i128, d: i128) -> [i128; 4] {
    let (dx, dy) = bs_fold(b, d); // delta from ORIGINAL (b,d)
    let a_new = redp(a + c * 196883 + dx);
    let dt = redp(d * 744);
    let b_new = redp(((b as u128) ^ (dt as u128)) as i128); // XOR with original d
    let c_new = redp(c + a_new * 143 + dy); // uses updated a
    let bt = redp(b_new * 168);
    let d_new = redp(((d as u128) ^ (bt as u128)) as i128); // XOR with updated b
    [a_new, b_new, c_new, d_new]
}

/// FIX F3 — round-key mixer. Mirrors `derive_round_key_v07`. All 64-bit.
/// `(rc ^ (r*GOLDEN) ^ mix) & 2^64-1`; the outer mask distributes over XOR, so
/// `r*GOLDEN` is a `wrapping_mul` and the whole thing stays in u64.
#[inline(always)]
fn derive_round_key(rc: u64, r: u64, block: u64) -> u64 {
    let hi = ((block >> 32) & 0xFFFF_FFFF) as i128;
    let lo = (block & 0xFFFF_FFFF) as i128;
    let x = redp(hi + HALF); // hi < 2^32, HALF ≈ 2^60 → < M61
    let y = redp(lo + HALF);
    let (mx, my) = bs_fold(x, y);
    let mix = (((mx as u128) ^ (my as u128)) as u64).wrapping_mul(GOLDEN); // low 64 bits
    rc ^ r.wrapping_mul(GOLDEN) ^ mix
}

/// One v0.7 permutation round. Step 1 SL(2,Z) and Step 4 rotation are unchanged
/// from v0.6; Steps 2–3 are the patched pieces.
#[inline(always)]
fn permute(state: [i128; 4], key: u64) -> [i128; 4] {
    // Step 1 — SL(2,Z) action.
    let s_exp = (key & 0x3) as i128 + 1;
    let t_exp = ((key >> 2) & 0xFFFF) as i128 + 1;
    let action = mat_mul(s_power(s_exp), t_power(t_exp));
    let st = mat_mod(mat_mul(state, action));

    // Step 2 — Feistel-BS (bijective).
    let st = feistel_bs_step(st[0], st[1], st[2], st[3]);

    // Step 3 — cross-mix (nonlinear (a,c)).
    let st = cross_mix_v07(st[0], st[1], st[2], st[3]);
    let (a, b, c, d) = (st[0], st[1], st[2], st[3]);

    // Step 4 — 61-bit rotations on a and d.
    let shift = ((key >> 18) % 53) as u32 + 5;
    let au = a as u128;
    let a2 = ((au << shift) | (au >> (61 - shift))) & MASK61;
    let du = d as u128;
    let d2 = ((du << (61 - shift)) | (du >> shift)) & MASK61;

    [redp(a2 as i128), redp(b), redp(c), redp(d2 as i128)]
}

/// Absorb one 64-bit block. Injection is unchanged; the round key now uses the
/// v0.7 mixer.
#[inline(always)]
fn absorb(state: [i128; 4], block: u64) -> [i128; 4] {
    let hi = ((block >> 32) & 0xFFFF_FFFF) as u128;
    let lo = (block & 0xFFFF_FFFF) as u128;
    let a = redp(((state[0] as u128) ^ (hi * 2654435761)) as i128);
    let b = redp(((state[1] as u128) ^ (lo * 2246822519)) as i128);
    let c = redp(((state[2] as u128) ^ (hi * 3266489917)) as i128);
    let d = redp(((state[3] as u128) ^ (lo * 668265263)) as i128);
    let mut st = [a, b, c, d];
    for r in 0..ROUNDS {
        let rc = ROUND_CONSTANTS[r % ROUND_CONSTANTS.len()];
        let key = derive_round_key(rc, r as u64, block);
        st = permute(st, key);
    }
    st
}

/// Squeeze `words` 64-bit words. Structure unchanged; permutation is v0.7.
#[inline(always)]
fn squeeze(mut st: [i128; 4], words: usize) -> Vec<u64> {
    let n = STRUCTURAL.len();
    let mut out = Vec::with_capacity(words);
    for i in 0..words {
        let k1 = (STRUCTURAL[i % n] as u128) ^ ((i as u128) * 0xDEAD_BEEF);
        let k2 = (STRUCTURAL[(i + 3) % n] as u128) ^ (((i + 1) as u128) * 0xCAFE_BABE);
        st = permute(st, k1 as u64);
        st = permute(st, k2 as u64);
        let axb = (st[0] as u128) ^ (st[1] as u128);
        let cxd = (st[2] as u128) ^ (st[3] as u128);
        let word = ((axb as i128) * 196883 + (cxd as i128)).rem_euclid(OUTPUT_MOD);
        out.push(word as u64);
    }
    out
}

/// Pad and split into big-endian 64-bit blocks (`_pad_and_block`).
fn pad_and_block(data: &[u8]) -> Vec<u64> {
    let msg_len = data.len() as u64;
    let mut p = data.to_vec();
    p.push(0x80);
    while p.len() % 8 != 0 {
        p.push(0x00);
    }
    p.extend_from_slice(&msg_len.to_be_bytes());
    let mut blocks = Vec::with_capacity(p.len() / 8);
    for ch in p.chunks_exact(8) {
        let mut w = [0u8; 8];
        w.copy_from_slice(ch);
        blocks.push(u64::from_be_bytes(w));
    }
    p.zeroize();
    blocks
}

fn digest_bytes(data: &[u8], output_bits: usize) -> Vec<u8> {
    let words = output_bits / 64;
    let mut st = mat_mod([0i128, -1, 1, 1]); // S·T reduced = [0, M61-1, 1, 1]
    let mut blocks = pad_and_block(data);
    for &blk in &blocks {
        st = absorb(st, blk);
    }
    st = absorb(st, output_bits as u64); // domain separation
    let mut ow = squeeze(st, words);
    let mut out = Vec::with_capacity(words * 8);
    for w in &ow {
        out.extend_from_slice(&w.to_be_bytes());
    }
    blocks.zeroize();
    st.zeroize();
    ow.zeroize();
    out
}

// ── Safe Rust API ─────────────────────────────────────────────────────────

/// Compute MonsterHash v0.7, returning `output_bits/8` big-endian bytes.
/// `output_bits` must be 256 or 512.
pub fn hash(data: &[u8], output_bits: usize) -> Vec<u8> {
    assert!(
        output_bits == 256 || output_bits == 512,
        "output_bits must be 256 or 512"
    );
    digest_bytes(data, output_bits)
}

/// Hex digest, lower-case.
pub fn hexdigest(data: &[u8], output_bits: usize) -> String {
    hash(data, output_bits)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

// ── C ABI ─────────────────────────────────────────────────────────────────

/// Write `output_bits/8` bytes of MonsterHash-v0.7(`data`) into `out`.
/// Returns 0 on success; -1 bad bits, -2 null data w/ len>0, -3 null out.
///
/// # Safety
/// `data` points to `data_len` readable bytes (or null iff `data_len==0`);
/// `out` points to ≥ `output_bits/8` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn monstercore_hash(
    data: *const u8,
    data_len: usize,
    output_bits: u32,
    out: *mut u8,
) -> i32 {
    if output_bits != 256 && output_bits != 512 {
        return -1;
    }
    if data.is_null() && data_len != 0 {
        return -2;
    }
    if out.is_null() {
        return -3;
    }
    let slice: &[u8] = if data_len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(data, data_len)
    };
    let mut digest = digest_bytes(slice, output_bits as usize);
    std::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len());
    digest.zeroize();
    0
}

/// Write the 32-byte MonsterHash v1.0 digest of `data` into `out`.
/// Returns 0 on success; -2 null data with len>0, -3 null out.
///
/// # Safety
/// `data` points to `data_len` readable bytes (or null iff `data_len==0`);
/// `out` points to ≥ 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn monstercore_hash_v10(
    data: *const u8,
    data_len: usize,
    out: *mut u8,
) -> i32 {
    if data.is_null() && data_len != 0 {
        return -2;
    }
    if out.is_null() {
        return -3;
    }
    let slice: &[u8] = if data_len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(data, data_len)
    };
    let mut digest = v10::hash(slice);
    std::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len());
    digest.zeroize();
    0
}

/// Write the MonsterHash-521 digest of `data` into `out`: `digest_len` bytes,
/// 64 or 32. Returns 0 on success; -1 for any other `digest_len`; -2 null data
/// with len>0; -3 null out.
///
/// # Safety
/// `data` points to `data_len` readable bytes (or null iff `data_len==0`);
/// `out` points to ≥ `digest_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn monstercore_hash_521(
    data: *const u8,
    data_len: usize,
    digest_len: usize,
    out: *mut u8,
) -> i32 {
    let Some(mut h) = v521::MonsterHash521::with_digest_len(digest_len) else {
        return -1;
    };
    if data.is_null() && data_len != 0 {
        return -2;
    }
    if out.is_null() {
        return -3;
    }
    if data_len != 0 {
        h.update(std::slice::from_raw_parts(data, data_len));
    }
    let mut digest = h.finalize();
    std::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len());
    digest.zeroize();
    0
}

// ── C ABI for the v1.0 modes (monstercore 0.6.0) ──────────────────────────
//
// Every function returns 0 on success; -2 if an input pointer is null while its
// length is nonzero; -3 if the output pointer is null; -4 for an argument the
// mode refuses (key shorter than 16 bytes, zero output length, AEAD nonce not
// 16 bytes, AEAD packet shorter than 48 bytes); -5 if an AEAD tag does not
// verify. Inputs and outputs may overlap only where a function says so.

/// `ptr[..len]`, or the empty slice for `len == 0`; `None` for a null pointer
/// with `len > 0`.
unsafe fn ffi_in<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if ptr.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(ptr, len))
    }
}

fn ffi_err(e: modes::ModeError) -> i32 {
    match e {
        modes::ModeError::AuthFailed => -5,
        _ => -4,
    }
}

/// Copy `v` into `out` (which holds `v.len()` bytes) and zeroize `v`. An empty
/// `v` writes nothing, so `out` may then be null.
unsafe fn ffi_out(mut v: Vec<u8>, out: *mut u8) -> i32 {
    if !v.is_empty() {
        std::ptr::copy(v.as_ptr(), out, v.len());
    }
    v.zeroize();
    0
}

macro_rules! ffi_try_in {
    ($p:expr, $n:expr) => {
        match ffi_in($p, $n) {
            Some(s) => s,
            None => return -2,
        }
    };
}

/// MonsterXOF-1.0: write `out_len` bytes of XOF(data, custom) into `out`.
///
/// # Safety
/// Each input pointer points to its length in readable bytes (or is null iff
/// that length is 0); `out` points to `out_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn monstercore_xof(
    data: *const u8,
    data_len: usize,
    custom: *const u8,
    custom_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let data = ffi_try_in!(data, data_len);
    let custom = ffi_try_in!(custom, custom_len);
    if out.is_null() {
        return -3;
    }
    match modes::xof(data, out_len, custom) {
        Ok(v) => ffi_out(v, out),
        Err(e) => ffi_err(e),
    }
}

/// MonsterMAC-1.0: write the `out_len`-byte tag of `msg` under `key` into `out`.
///
/// # Safety
/// As [`monstercore_xof`].
#[no_mangle]
pub unsafe extern "C" fn monstercore_mac(
    key: *const u8,
    key_len: usize,
    custom: *const u8,
    custom_len: usize,
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let key = ffi_try_in!(key, key_len);
    let custom = ffi_try_in!(custom, custom_len);
    let msg = ffi_try_in!(msg, msg_len);
    if out.is_null() {
        return -3;
    }
    match modes::mac(key, msg, out_len, custom) {
        Ok(v) => ffi_out(v, out),
        Err(e) => ffi_err(e),
    }
}

/// MonsterKDF-1.0: write `out_len` bytes of key material into `out`.
///
/// # Safety
/// As [`monstercore_xof`].
#[no_mangle]
pub unsafe extern "C" fn monstercore_kdf(
    key: *const u8,
    key_len: usize,
    custom: *const u8,
    custom_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let key = ffi_try_in!(key, key_len);
    let custom = ffi_try_in!(custom, custom_len);
    let salt = ffi_try_in!(salt, salt_len);
    let info = ffi_try_in!(info, info_len);
    if out.is_null() {
        return -3;
    }
    match modes::kdf(key, info, out_len, custom, salt) {
        Ok(v) => ffi_out(v, out),
        Err(e) => ffi_err(e),
    }
}

/// MonsterSTR-1.0: write `data` XOR the keystream for `(key, nonce)` into `out`
/// (`data_len` bytes). `out` may equal `data`.
///
/// # Safety
/// As [`monstercore_xof`], with `out` holding `data_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn monstercore_stream_xor(
    key: *const u8,
    key_len: usize,
    custom: *const u8,
    custom_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
) -> i32 {
    let key = ffi_try_in!(key, key_len);
    let custom = ffi_try_in!(custom, custom_len);
    let nonce = ffi_try_in!(nonce, nonce_len);
    let data = ffi_try_in!(data, data_len);
    if out.is_null() && data_len != 0 {
        return -3;
    }
    match modes::stream_xor(key, nonce, data, custom) {
        Ok(v) => ffi_out(v, out),
        Err(e) => ffi_err(e),
    }
}

/// MonsterAEAD-1.0: write nonce (16) ‖ ciphertext ‖ tag (32) into `out`, which
/// holds `pt_len + 48` bytes. A nonce must never repeat under one key.
///
/// # Safety
/// As [`monstercore_xof`]; `nonce` points to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn monstercore_aead_encrypt(
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    ad: *const u8,
    ad_len: usize,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
) -> i32 {
    let key = ffi_try_in!(key, key_len);
    let nonce = ffi_try_in!(nonce, modes::NONCE_BYTES);
    let ad = ffi_try_in!(ad, ad_len);
    let pt = ffi_try_in!(pt, pt_len);
    if out.is_null() {
        return -3;
    }
    match modes::aead_encrypt(key, nonce, pt, ad) {
        Ok(v) => ffi_out(v, out),
        Err(e) => ffi_err(e),
    }
}

/// Verify and decrypt a MonsterAEAD-1.0 packet into `out`, which holds
/// `packet_len - 48` bytes. Returns -5, writing nothing, if the tag does not verify.
///
/// # Safety
/// As [`monstercore_xof`].
#[no_mangle]
pub unsafe extern "C" fn monstercore_aead_decrypt(
    key: *const u8,
    key_len: usize,
    ad: *const u8,
    ad_len: usize,
    packet: *const u8,
    packet_len: usize,
    out: *mut u8,
) -> i32 {
    let key = ffi_try_in!(key, key_len);
    let ad = ffi_try_in!(ad, ad_len);
    let packet = ffi_try_in!(packet, packet_len);
    if out.is_null() && packet_len > modes::NONCE_BYTES + modes::AEAD_TAG_BYTES {
        return -3;
    }
    match modes::aead_decrypt(key, packet, ad) {
        Ok(v) => ffi_out(v, out),
        Err(e) => ffi_err(e),
    }
}

/// Packed version 0x00_MM_mm_pp → 0x00000700 for crate 0.7.0 (adds MonsterHash-521).
/// (v0.7 shipped 0x0003_0000, which this layout decodes as "3.0.0" — fixed in v0.8.)
#[no_mangle]
pub extern "C" fn monstercore_version() -> u32 {
    0x0000_0700
}

// ── Tests ─────────────────────────────────────────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_state_matches_reference() {
        assert_eq!(mat_mod([0i128, -1, 1, 1]), [0, MODULUS - 1, 1, 1]);
    }

    #[test]
    fn output_lengths() {
        assert_eq!(hash(b"abc", 256).len(), 32);
        assert_eq!(hash(b"abc", 512).len(), 64);
    }

    #[test]
    fn hash_521_c_abi() {
        let mut out = [0u8; 64];
        unsafe {
            assert_eq!(monstercore_hash_521(b"abc".as_ptr(), 3, 64, out.as_mut_ptr()), 0);
            assert_eq!(out, v521::hash(b"abc"));
            assert_eq!(monstercore_hash_521(std::ptr::null(), 0, 32, out.as_mut_ptr()), 0);
            assert_eq!(out[..32], v521::hash32(b"")[..]);
            assert_eq!(monstercore_hash_521(b"abc".as_ptr(), 3, 48, out.as_mut_ptr()), -1);
            assert_eq!(monstercore_hash_521(std::ptr::null(), 3, 64, out.as_mut_ptr()), -2);
            assert_eq!(monstercore_hash_521(b"abc".as_ptr(), 3, 64, std::ptr::null_mut()), -3);
        }
        assert_eq!(monstercore_version(), 0x0000_0700);
    }

    #[test]
    fn output_length_domain_separation() {
        let h256 = hash(b"same message", 256);
        let h512 = hash(b"same message", 512);
        assert_ne!(h256[..], h512[..32]);
    }

    #[test]
    #[should_panic]
    fn rejects_bad_output_bits() {
        let _ = hash(b"x", 384);
    }

    /// Prove `zeroize` clears the heap in place (observable, not elided).
    #[test]
    fn zeroize_clears_heap_in_place() {
        let mut secret: Vec<u8> = b"SECRET-KEY-MATERIAL-0123456789".to_vec();
        let ptr = secret.as_ptr();
        let len = secret.len();
        assert_ne!(unsafe { std::slice::from_raw_parts(ptr, len) }, &[0u8; 30][..]);
        secret.zeroize();
        let after = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(after.iter().all(|&b| b == 0), "heap not zeroized");
    }
}
