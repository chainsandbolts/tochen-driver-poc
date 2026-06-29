/* ofb_decrypt.h -- JRSUKD25 OFB decryptor (FAITHFUL custom-cipher port)
 *
 * This header declares the public surface of the JRSUKD25 OFB decryptor.
 * The implementation is a byte-faithful port of the JRSUKD25.SYS internal
 * block cipher (Square/AES-family SPN with 4x256 custom S-boxes and a
 * weight-4 GF(2) linear diffusion -- NOT vendor AES), driven in OFB mode.
 *
 * See the comment block at the top of ofb_decrypt.c for full provenance.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --------------------------------------------------------------------- *
 * Return codes                                                          *
 * --------------------------------------------------------------------- */
#define OFB_DECRYPT_OK                       0
#define OFB_DECRYPT_ERR_BADARG               1
#define OFB_DECRYPT_ERR_KEYLEN_UNSUPPORTED (-100)
#define OFB_DECRYPT_ERR_INTERNAL           (-200)

/* --------------------------------------------------------------------- *
 * Primary entry point (legacy signature, used by kernel_module_inspect) *
 *                                                                       *
 *   key     : key bytes                                                 *
 *   key_len : 16 or 32 bytes (JRSUKD25 accepts only these two)          *
 *   iv      : 16 bytes; pass NULL to use IV_CONST_BYTES                 *
 *   ct      : ciphertext input                                          *
 *   pt      : plaintext output (may alias ct)                           *
 *   ct_len  : length in bytes (no padding requirement; tail < 16 is     *
 *             XOR-only against the truncated keystream block)           *
 *                                                                       *
 * Returns OFB_DECRYPT_OK (0) on success.                                *
 * Returns OFB_DECRYPT_ERR_BADARG (1) on NULL pointer (key/ct/pt) with   *
 *   ct_len > 0; ct_len == 0 is a no-op success.                         *
 * Returns OFB_DECRYPT_ERR_KEYLEN_UNSUPPORTED (-100) for key_len not in  *
 *   {16, 32}.  Note: JRSUKD25 specifically rejects 24-byte keys.        *
 * --------------------------------------------------------------------- */
int ofb_decrypt(const uint8_t *key, size_t key_len, const uint8_t *iv,
                const uint8_t *ct, uint8_t *pt, size_t ct_len);

/* IV constant recovered from JRSUKD25 .data @ 0x140008848 (all-zero in
 * the static image; the driver copies this verbatim into the persistent
 * feedback register at xmmword_14000881C). */
extern const uint8_t IV_CONST_BYTES[16];

/* --------------------------------------------------------------------- *
 * Convenience alias kept for source-compat with existing call sites in  *
 * kernel_module_inspect.c.  Parameter order matches the historical      *
 * shim's:                                                               *
 *   jrsukd25_ofb_decrypt(key, key_len, iv, ct, pt, ct_len)              *
 * --------------------------------------------------------------------- */
static __inline int jrsukd25_ofb_decrypt(const uint8_t *key, int key_len,
                                         const uint8_t *iv,
                                         const uint8_t *ct, uint8_t *pt,
                                         unsigned int ct_len)
{
    return ofb_decrypt(key, (size_t)key_len, iv, ct, pt, (size_t)ct_len);
}

#ifdef __cplusplus
}
#endif
