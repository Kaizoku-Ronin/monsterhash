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

/* Packed version number: 0x00_MM_mm_pp. 0.3.0 -> 0x00030000. */
uint32_t monstercore_version(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* MONSTERCORE_H */
