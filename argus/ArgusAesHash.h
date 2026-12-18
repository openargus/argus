/* AES-128 for a single, exactly 16-byte table key. Other lengths use SipHash
 * with an independent secret. The ciphertext is private to the flow table. */
#ifndef ARGUS_AES_HASH_H
#define ARGUS_AES_HASH_H

#include <stdint.h>
#include <string.h>

#if defined(__aarch64__) && defined(__ARM_FEATURE_AES) && !defined(__AARCH64EB__)
#include <arm_neon.h>
#define ARGUS_AES_HASH 1
#define ARGUS_AES_TARGET

static inline int ArgusCpuHasAes(void) { return 1; }

static inline uint32_t
ArgusAesRotSubWord(uint32_t w)
{
   /* Identical columns make ShiftRows a no-op for the key schedule's SubWord. */
   uint8x16_t columns = vreinterpretq_u8_u32(vdupq_n_u32((w >> 8) | (w << 24)));
   return vgetq_lane_u32(vreinterpretq_u32_u8(vaeseq_u8(columns, vdupq_n_u8(0))), 0);
}

static inline uint64_t
ArgusAesHash16(const uint32_t keys[11][4], const unsigned int *words)
{
   uint8x16_t x = vld1q_u8((const uint8_t *)words);
   for (int r = 0; r < 9; r++)
      x = vaesmcq_u8(vaeseq_u8(x, vld1q_u8((const uint8_t *)keys[r])));
   x = vaeseq_u8(x, vld1q_u8((const uint8_t *)keys[9]));
   x = veorq_u8(x, vld1q_u8((const uint8_t *)keys[10]));
   return vgetq_lane_u64(vreinterpretq_u64_u8(x), 0);
}

#elif defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
#include <wmmintrin.h>
#define ARGUS_AES_HASH 1
#define ARGUS_AES_TARGET __attribute__((target("aes,sse2")))

static inline int ArgusCpuHasAes(void) { return __builtin_cpu_supports("aes") != 0; }

static inline ARGUS_AES_TARGET uint32_t
ArgusAesRotSubWord(uint32_t w)
{
   __m128i t = _mm_aeskeygenassist_si128(_mm_set1_epi32(w), 0);
   return _mm_cvtsi128_si32(_mm_shuffle_epi32(t, 0xff));
}

static inline ARGUS_AES_TARGET uint64_t
ArgusAesHash16(const uint32_t keys[11][4], const unsigned int *words)
{
   __m128i x = _mm_loadu_si128((const __m128i *)words);
   x = _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)keys[0]));
   for (int r = 1; r < 10; r++)
      x = _mm_aesenc_si128(x, _mm_loadu_si128((const __m128i *)keys[r]));
   x = _mm_aesenclast_si128(x, _mm_loadu_si128((const __m128i *)keys[10]));
   return (uint64_t)_mm_cvtsi128_si64(x);
}
#endif

#ifdef ARGUS_AES_HASH
static ARGUS_AES_TARGET void
ArgusAesExpand(uint32_t keys[11][4], const void *secret)
{
   uint8_t rcon = 1;
   memcpy(keys[0], secret, 16);
   for (int r = 1; r <= 10; r++) {
      uint32_t w = ArgusAesRotSubWord(keys[r - 1][3]) ^ rcon;
      for (int i = 0; i < 4; i++) {
         w ^= keys[r - 1][i];
         keys[r][i] = w;
      }
      rcon = (rcon << 1) ^ ((rcon & 0x80) ? 0x1b : 0);
   }
}
#endif
#endif
