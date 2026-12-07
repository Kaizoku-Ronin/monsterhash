/* monstercore.h — C ABI for MonsterCore, a bit-exact native port of MonsterHash.
 *
 * Link against libmonstercore.so (cdylib). All output is byte-identical to the
 * Python reference `mtft.monster_hash.MonsterHash(output_bits).digest`.
 *
 * Example:
 *     #include "monstercore.h"
 *     unsigned char out[32];
 *     int rc = monstercore_hash((const unsigned char*)"abc", 3, 256, out);
 *     // rc == 0, out[0..32) holds the 256-bit digest, big-endian.
 */
#ifndef MONSTERCORE_H
#define MONSTERCORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Compute MonsterHash of `data` (`data_len` bytes) and write `output_bits/8`
 * bytes of digest into `out` (caller-allocated).
 *
 *   output_bits : must be 256 or 512.
 *   out         : must have room for output_bits/8 bytes (32 or 64).
 *
 * Returns:
 *    0  success
 *   -1  output_bits not in {256, 512}
 *   -2  data is NULL while data_len != 0
 *   -3  out is NULL
 *
 * Sensitive intermediate state is zeroized before return. The digest written to
 * `out` and the input buffer `data` are owned by the caller.
 */
int32_t monstercore_hash(const uint8_t *data, size_t data_len,
                         uint32_t output_bits, uint8_t *out);

/* MonsterHash v1.0 (true sponge over 2^127 - 1): write the 32-byte digest of
 * `data` (`data_len` bytes) into `out` (caller-allocated, at least 32 bytes).
 * Bits 127 and 255 of the digest (the top bits of bytes 15 and 31) are always 0.
 *
 * Returns:
 *    0  success
 *   -2  data is NULL while data_len != 0
 *   -3  out is NULL
 *
 * Not compatible with monstercore_hash (v0.8): every digest differs.
 */
int32_t monstercore_hash_v10(const uint8_t *data, size_t data_len, uint8_t *out);

/* MonsterHash-521 (crate 0.7.0), the high-security tier: v1.0's sponge over
 * 2^521 - 1 with 29 rounds. Writes the digest_len-byte digest of data into out:
 * 64 bytes (claim 2^256), or 32 bytes as an option (claim 2^128). The two
 * lengths give unrelated digests.
 *
 * Returns:
 *    0  success
 *   -1  digest_len is neither 32 nor 64
 *   -2  data is NULL while data_len != 0
 *   -3  out is NULL
 */
int32_t monstercore_hash_521(const uint8_t *data, size_t data_len, size_t digest_len,
                             uint8_t *out);

/* MonsterHash v1.0 modes (crate 0.6.0): XOF, MAC, KDF, keystream, and the
 * MonsterAEAD-1.0 recipe. Keys must be at least 16 bytes (use 32); a nonce must
 * never repeat under one key. Every function returns:
 *    0  success
 *   -2  an input pointer is NULL while its length is nonzero
 *   -3  out is NULL
 *   -4  a refused argument: key under 16 bytes, zero output length,
 *       or an AEAD packet shorter than 48 bytes
 *   -5  the AEAD tag does not verify (nothing is written)
 */
int32_t monstercore_xof(const uint8_t *data, size_t data_len,
                        const uint8_t *custom, size_t custom_len,
                        uint8_t *out, size_t out_len);
int32_t monstercore_mac(const uint8_t *key, size_t key_len,
                        const uint8_t *custom, size_t custom_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t *out, size_t out_len);
int32_t monstercore_kdf(const uint8_t *key, size_t key_len,
                        const uint8_t *custom, size_t custom_len,
                        const uint8_t *salt, size_t salt_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t *out, size_t out_len);
/* out holds data_len bytes and may equal data. */
int32_t monstercore_stream_xor(const uint8_t *key, size_t key_len,
                               const uint8_t *custom, size_t custom_len,
                               const uint8_t *nonce, size_t nonce_len,
                               const uint8_t *data, size_t data_len,
                               uint8_t *out);
/* nonce is 16 bytes; out holds pt_len + 48 bytes: nonce || ciphertext || tag. */
int32_t monstercore_aead_encrypt(const uint8_t *key, size_t key_len,
                                 const uint8_t *nonce,
                                 const uint8_t *ad, size_t ad_len,
                                 const uint8_t *pt, size_t pt_len,
                                 uint8_t *out);
/* out holds packet_len - 48 bytes. */
int32_t monstercore_aead_decrypt(const uint8_t *key, size_t key_len,
                                 const uint8_t *ad, size_t ad_len,
                                 const uint8_t *packet, size_t packet_len,
                                 uint8_t *out);

/* Packed version number: 0x00_MM_mm_pp. 0.7.0 -> 0x00000700. */
uint32_t monstercore_version(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* MONSTERCORE_H */
