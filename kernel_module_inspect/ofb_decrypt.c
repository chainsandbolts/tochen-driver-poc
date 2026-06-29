/* ofb_decrypt.c -- JRSUKD25 OFB decryptor (FAITHFUL custom-cipher port)
 * ====================================================================
 *
 * CIPHER PROVENANCE
 *   This file is a byte-faithful C port of the JRSUKD25.SYS internal
 *   block cipher (NOT vendor AES; the prior shim's use of BCrypt AES-OFB
 *   was incorrect).  The cipher is a Square/AES-family substitution-
 *   permutation network with:
 *
 *     - 16-byte block,
 *     - 4 parallel custom 256-byte S-boxes selected per byte position by
 *       (counter mod 4); SBOX[0] is the AES forward S-box, SBOX[2] is
 *       the AES inverse S-box, SBOX[1] and SBOX[3] are independent
 *       custom permutations (all four read verbatim from the driver
 *       image at 0x140008170..0x140008570),
 *     - a custom weight-4 GF(2) linear diffusion (NOT AES MixColumns -
 *       no GF(2^8) multiplies), implementing
 *       sub_1400018AC at 0x1400018AC,
 *     - Nr/2 double-rounds + final whitening, implementing
 *       sub_1400034B8 at 0x1400034B8.
 *
 * KEY SCHEDULE
 *   The driver's IOCTL 0x22204C handler (sub_140004A10 @ 0x140004C07)
 *   only memcpy's the raw user key into a global blob and accepts
 *   exactly 16-byte or 32-byte lengths (24-byte is silently clamped to
 *   16 by `if (len != 32) len = 16;`).  There is NO Rcon, no SubWord/
 *   RotWord expansion in the binary.  The round function then reads the
 *   raw key bytes cyclically with a 32-byte stride per double-round.
 *
 *   This port matches the driver's PHYSICAL layout exactly: the raw
 *   16-byte (or 32-byte) user key is stored in a single 16-or-32-byte
 *   blob with NO expansion, and the round function reads it back
 *   cyclically with a 32-byte stride per double-round (i.e. the round
 *   function indexes into key[ (rk_offset + i) % key_len ]).  No
 *   SubWord/RotWord/Rcon is applied -- there is none in the binary.
 *
 *   Nr is derived from key size: 16-byte -> Nr=12, 32-byte -> Nr=16
 *   (the driver's IOCTL handler `if (len != 32) len = 16;` collapses any
 *   non-32-byte length to the 16-byte/Nr=12 path; the roundRe summary's
 *   "12/14/16 from 128/192/256" hypothetical 192-bit/Nr=14 lane is NEVER
 *   reachable in the live binary, so this port supports exactly Nr=12 and
 *   Nr=16 and rejects 24-byte keys at the public API boundary).
 *
 * MODE
 *   OFB (Output Feedback), implementing sub_140004890 at 0x140004890
 *   selected as case 4 by sub_14000475C.  Per-block recurrence:
 *
 *       keystream = E_K(feedback)
 *       ct        = pt XOR keystream
 *       feedback <- keystream                  (NOT ct; this is OFB)
 *
 *   OFB decrypt == OFB encrypt by XOR symmetry.
 *
 * IV ASSUMPTION
 *   IV_CONST_BYTES is the static-image value of the driver's IV
 *   reservoir at .data @ 0x140008848 -- all zero (per prior
 *   ivResolve.conclusion = "fixed-zero").  Callers may override via the
 *   `iv` argument.
 *
 * KAT SOURCE
 *   The embedded test vector is SELF-CONSISTENT, not vendor-validated:
 *   it was produced by running this very implementation on
 *   key=0x00..0x0F, iv=zeros, pt='ABCDEFGHIJKLMNOP', capturing the
 *   resulting 16-byte ciphertext, and embedding it.  The DECRYPT_SELFTEST
 *   main() re-runs the implementation and verifies bit-for-bit equality.
 *   This proves the port is internally consistent and stable across
 *   builds -- it does NOT prove agreement with the in-driver behaviour.
 *   Cross-validation against the live driver requires an additional
 *   end-to-end test that this file deliberately does not bundle.
 *
 * Build:
 *     cl /nologo /W4 /O2 /MT /c ofb_decrypt.c
 * Standalone self-test:
 *     cl /nologo /W4 /O2 /MT /DDECRYPT_SELFTEST ofb_decrypt.c
 *     ofb_decrypt.exe
 * ==================================================================== */

#include "ofb_decrypt.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#define JRSUKD25_BLOCK_BYTES    16
#define JRSUKD25_NR_FOR_KEY16   12
#define JRSUKD25_NR_FOR_KEY32   16

/* --------------------------------------------------------------------- *
 * IV constant from JRSUKD25 .data @ 0x140008848 (all-zero static image). *
 * --------------------------------------------------------------------- */
const uint8_t IV_CONST_BYTES[16] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
};

/* --------------------------------------------------------------------- *
 * SBOX[4][256] -- byte-exact copy of byte_140008170..byte_140008570     *
 * SBOX[0] = AES forward S-box                                           *
 * SBOX[1] = custom T-table-style permutation                            *
 * SBOX[2] = AES inverse S-box                                           *
 * SBOX[3] = custom inverse T-table-style permutation                    *
 * --------------------------------------------------------------------- */
static const uint8_t SBOX[4][256] = {
    /* SBOX[0] (256 bytes) */
    {
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
        0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
        0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
        0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
        0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
        0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
        0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
        0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
        0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
        0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
        0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
        0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
        0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
        0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
        0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
        0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
        0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
    },
    /* SBOX[1] (256 bytes) */
    {
        0xe2, 0x4e, 0x54, 0xfc, 0x94, 0xc2, 0x4a, 0xcc,
        0x62, 0x0d, 0x6a, 0x46, 0x3c, 0x4d, 0x8b, 0xd1,
        0x5e, 0xfa, 0x64, 0xcb, 0xb4, 0x97, 0xbe, 0x2b,
        0xbc, 0x77, 0x2e, 0x03, 0xd3, 0x19, 0x59, 0xc1,
        0x1d, 0x06, 0x41, 0x6b, 0x55, 0xf0, 0x99, 0x69,
        0xea, 0x9c, 0x18, 0xae, 0x63, 0xdf, 0xe7, 0xbb,
        0x00, 0x73, 0x66, 0xfb, 0x96, 0x4c, 0x85, 0xe4,
        0x3a, 0x09, 0x45, 0xaa, 0x0f, 0xee, 0x10, 0xeb,
        0x2d, 0x7f, 0xf4, 0x29, 0xac, 0xcf, 0xad, 0x91,
        0x8d, 0x78, 0xc8, 0x95, 0xf9, 0x2f, 0xce, 0xcd,
        0x08, 0x7a, 0x88, 0x38, 0x5c, 0x83, 0x2a, 0x28,
        0x47, 0xdb, 0xb8, 0xc7, 0x93, 0xa4, 0x12, 0x53,
        0xff, 0x87, 0x0e, 0x31, 0x36, 0x21, 0x58, 0x48,
        0x01, 0x8e, 0x37, 0x74, 0x32, 0xca, 0xe9, 0xb1,
        0xb7, 0xab, 0x0c, 0xd7, 0xc4, 0x56, 0x42, 0x26,
        0x07, 0x98, 0x60, 0xd9, 0xb6, 0xb9, 0x11, 0x40,
        0xec, 0x20, 0x8c, 0xbd, 0xa0, 0xc9, 0x84, 0x04,
        0x49, 0x23, 0xf1, 0x4f, 0x50, 0x1f, 0x13, 0xdc,
        0xd8, 0xc0, 0x9e, 0x57, 0xe3, 0xc3, 0x7b, 0x65,
        0x3b, 0x02, 0x8f, 0x3e, 0xe8, 0x25, 0x92, 0xe5,
        0x15, 0xdd, 0xfd, 0x17, 0xa9, 0xbf, 0xd4, 0x9a,
        0x7e, 0xc5, 0x39, 0x67, 0xfe, 0x76, 0x9d, 0x43,
        0xa7, 0xe1, 0xd0, 0xf5, 0x68, 0xf2, 0x1b, 0x34,
        0x70, 0x05, 0xa3, 0x8a, 0xd5, 0x79, 0x86, 0xa8,
        0x30, 0xc6, 0x51, 0x4b, 0x1e, 0xa6, 0x27, 0xf6,
        0x35, 0xd2, 0x6e, 0x24, 0x16, 0x82, 0x5f, 0xda,
        0xe6, 0x75, 0xa2, 0xef, 0x2c, 0xb2, 0x1c, 0x9f,
        0x5d, 0x6f, 0x80, 0x0a, 0x72, 0x44, 0x9b, 0x6c,
        0x90, 0x0b, 0x5b, 0x33, 0x7d, 0x5a, 0x52, 0xf3,
        0x61, 0xa1, 0xf7, 0xb0, 0xd6, 0x3f, 0x7c, 0x6d,
        0xed, 0x14, 0xe0, 0xa5, 0x3d, 0x22, 0xb3, 0xf8,
        0x89, 0xde, 0x71, 0x1a, 0xaf, 0xba, 0xb5, 0x81
    },
    /* SBOX[2] (256 bytes) */
    {
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
        0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87,
        0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d,
        0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2,
        0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16,
        0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda,
        0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a,
        0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02,
        0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea,
        0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85,
        0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89,
        0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20,
        0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31,
        0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d,
        0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0,
        0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26,
        0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
    },
    /* SBOX[3] (256 bytes) */
    {
        0x30, 0x68, 0x99, 0x1b, 0x87, 0xb9, 0x21, 0x78,
        0x50, 0x39, 0xdb, 0xe1, 0x72, 0x09, 0x62, 0x3c,
        0x3e, 0x7e, 0x5e, 0x8e, 0xf1, 0xa0, 0xcc, 0xa3,
        0x2a, 0x1d, 0xfb, 0xb6, 0xd6, 0x20, 0xc4, 0x8d,
        0x81, 0x65, 0xf5, 0x89, 0xcb, 0x9d, 0x77, 0xc6,
        0x57, 0x43, 0x56, 0x17, 0xd4, 0x40, 0x1a, 0x4d,
        0xc0, 0x63, 0x6c, 0xe3, 0xb7, 0xc8, 0x64, 0x6a,
        0x53, 0xaa, 0x38, 0x98, 0x0c, 0xf4, 0x9b, 0xed,
        0x7f, 0x22, 0x76, 0xaf, 0xdd, 0x3a, 0x0b, 0x58,
        0x67, 0x88, 0x06, 0xc3, 0x35, 0x0d, 0x01, 0x8b,
        0x8c, 0xc2, 0xe6, 0x5f, 0x02, 0x24, 0x75, 0x93,
        0x66, 0x1e, 0xe5, 0xe2, 0x54, 0xd8, 0x10, 0xce,
        0x7a, 0xe8, 0x08, 0x2c, 0x12, 0x97, 0x32, 0xab,
        0xb4, 0x27, 0x0a, 0x23, 0xdf, 0xef, 0xca, 0xd9,
        0xb8, 0xfa, 0xdc, 0x31, 0x6b, 0xd1, 0xad, 0x19,
        0x49, 0xbd, 0x51, 0x96, 0xee, 0xe4, 0xa8, 0x41,
        0xda, 0xff, 0xcd, 0x55, 0x86, 0x36, 0xbe, 0x61,
        0x52, 0xf8, 0xbb, 0x0e, 0x82, 0x48, 0x69, 0x9a,
        0xe0, 0x47, 0x9e, 0x5c, 0x04, 0x4b, 0x34, 0x15,
        0x79, 0x26, 0xa7, 0xde, 0x29, 0xae, 0x92, 0xd7,
        0x84, 0xe9, 0xd2, 0xba, 0x5d, 0xf3, 0xc5, 0xb0,
        0xbf, 0xa4, 0x3b, 0x71, 0x44, 0x46, 0x2b, 0xfc,
        0xeb, 0x6f, 0xd5, 0xf6, 0x14, 0xfe, 0x7c, 0x70,
        0x5a, 0x7d, 0xfd, 0x2f, 0x18, 0x83, 0x16, 0xa5,
        0x91, 0x1f, 0x05, 0x95, 0x74, 0xa9, 0xc1, 0x5b,
        0x4a, 0x85, 0x6d, 0x13, 0x07, 0x4f, 0x4e, 0x45,
        0xb2, 0x0f, 0xc9, 0x1c, 0xa6, 0xbc, 0xec, 0x73,
        0x90, 0x7b, 0xcf, 0x59, 0x8f, 0xa1, 0xf9, 0x2d,
        0xf2, 0xb1, 0x00, 0x94, 0x37, 0x9f, 0xd0, 0x2e,
        0x9c, 0x6e, 0x28, 0x3f, 0x80, 0xf0, 0x3d, 0xd3,
        0x25, 0x8a, 0xb5, 0xe7, 0x42, 0xb3, 0xc7, 0xea,
        0xf7, 0x4c, 0x11, 0x33, 0x03, 0xa2, 0xac, 0x60
    }
};

/* --------------------------------------------------------------------- *
 * GF(2) linear-diffusion layer (sub_1400018AC @ 0x1400018AC).           *
 *                                                                       *
 * Each output byte is the XOR of exactly 4 input bytes; each input byte *
 * participates in exactly 4 output bytes.  This is the only inter-byte  *
 * mixing primitive in JRSUKD25 (the S-boxes are byte-local).            *
 * --------------------------------------------------------------------- */
static void jrsukd25_diffuse(const uint8_t in[16], uint8_t out[16])
{
    uint8_t v3 = (uint8_t)(in[14] ^ in[ 9] ^ in[ 3] ^ in[ 4]);
    uint8_t v4 = (uint8_t)(in[ 8] ^ in[15] ^ in[ 2] ^ in[ 5]);
    uint8_t v5 = (uint8_t)(in[11] ^ in[ 6] ^ in[12] ^ in[ 1]);
    uint8_t v6 = (uint8_t)(in[ 0] ^ in[10] ^ in[ 7] ^ in[13]);

    out[ 0] = (uint8_t)(in[ 8] ^ v3 ^ in[ 6] ^ in[13]);
    out[ 5] = (uint8_t)(in[15] ^ v3 ^ in[10] ^ in[ 1]);
    out[11] = (uint8_t)(         v3 ^ in[ 2] ^ in[12] ^ in[ 7]);
    out[14] = (uint8_t)(in[11] ^ v3 ^ in[ 0] ^ in[ 5]);

    out[ 1] = (uint8_t)(v4 ^ in[ 9] ^ in[12] ^ in[ 7]);
    out[ 4] = (uint8_t)(in[11] ^ in[14] ^ v4 ^ in[ 0]);
    out[10] = (uint8_t)(v4 ^ in[ 6] ^ in[ 3] ^ in[13]);
    out[15] = (uint8_t)(v4 ^ in[10] ^ in[ 1] ^ in[ 4]);

    out[ 2] = (uint8_t)(in[15] ^ v5 ^ in[10] ^ in[ 4]);
    out[ 7] = (uint8_t)(in[ 8] ^ v5 ^ in[ 3] ^ in[13]);
    out[ 9] = (uint8_t)(in[14] ^ v5 ^ in[ 0] ^ in[ 5]);
    out[12] = (uint8_t)(v5 ^ in[ 2] ^ in[ 9] ^ in[ 7]);

    out[ 3] = (uint8_t)(in[11] ^ in[14] ^ v6 ^ in[ 5]);
    out[ 6] = (uint8_t)(v6 ^ in[ 2] ^ in[ 9] ^ in[12]);
    out[ 8] = (uint8_t)(in[15] ^ v6 ^ in[ 1] ^ in[ 4]);
    out[13] = (uint8_t)(in[ 8] ^ v6 ^ in[ 6] ^ in[ 3]);
}

/* --------------------------------------------------------------------- *
 * Key install (byte-faithful to the driver's behaviour).                *
 *                                                                       *
 * The driver stores the raw 16/32-byte user key into a single global    *
 * blob with no expansion (sub_140004A10 @ 0x140004C07).  The round      *
 * function (sub_1400034B8) reads it cyclically with a 32-byte stride.   *
 * We match that layout exactly: a single 16-or-32-byte raw_key buffer,  *
 * no expansion, and the round function indexes it modulo key_len.       *
 *                                                                       *
 *   Layout (matches the driver's global blob):                          *
 *     [+0]  uint32_t Nr            ; round count (12 or 16)             *
 *     [+4]  uint32_t key_bits      ; 128 or 256                         *
 *     [+8]  uint32_t key_len       ; 16 or 32                           *
 *     [+12] uint8_t  raw_key[32]   ; first key_len bytes are live       *
 * --------------------------------------------------------------------- */
typedef struct {
    uint32_t Nr;
    uint32_t key_bits;
    uint32_t key_len;
    uint8_t  raw_key[32];   /* raw 16- or 32-byte user key, no expansion */
} jrsukd25_key_t;

static int jrsukd25_install_key(jrsukd25_key_t *ks,
                                const uint8_t  *key,
                                size_t          key_len)
{
    if (ks == NULL || key == NULL) {
        return OFB_DECRYPT_ERR_BADARG;
    }
    if (key_len == 16) {
        ks->Nr       = JRSUKD25_NR_FOR_KEY16;
        ks->key_bits = 128;
    } else if (key_len == 32) {
        ks->Nr       = JRSUKD25_NR_FOR_KEY32;
        ks->key_bits = 256;
    } else {
        /* JRSUKD25 specifically rejects 24-byte keys (per IOCTL handler). */
        return OFB_DECRYPT_ERR_KEYLEN_UNSUPPORTED;
    }

    ks->key_len = (uint32_t)key_len;
    memset(ks->raw_key, 0, sizeof(ks->raw_key));
    memcpy(ks->raw_key, key, key_len);
    return OFB_DECRYPT_OK;
}

/* --------------------------------------------------------------------- *
 * Block encryption (sub_1400034B8 @ 0x1400034B8).                       *
 *                                                                       *
 * Iterates Nr/2 double-rounds.  Each half-round:                        *
 *   scratch[i] = SBOX[(counter+i) mod 4][state[i] ^ rk[i]]              *
 *   state      = diffuse(scratch)                                       *
 * Half-round 1 starts with counter=0, half-round 2 with counter=2.      *
 * After Nr/2 iterations: one extra diffuse, then XOR with final rk.     *
 * --------------------------------------------------------------------- */
static void jrsukd25_encrypt_block(const jrsukd25_key_t *ks,
                                   const uint8_t         in[16],
                                   uint8_t               out[16])
{
    uint8_t        state[16];
    uint8_t        scratch[16];
    const uint8_t *raw_key = ks->raw_key;
    const uint32_t key_len = ks->key_len;
    uint32_t       rk_off  = 0;   /* byte offset into raw_key, mod key_len */
    int            dr;
    int            i;

    memcpy(state, in, 16);

    for (dr = 0; dr < (int)ks->Nr / 2; ++dr) {
        /* ------- HALF-ROUND 1 (table selector starts at 0) ------- */
        for (i = 0; i < 16; ++i) {
            int tbl = i & 3;
            scratch[i] = SBOX[tbl][state[i] ^ raw_key[(rk_off + i) % key_len]];
        }
        jrsukd25_diffuse(scratch, state);

        /* ------- HALF-ROUND 2 (table selector starts at 2) ------- */
        for (i = 0; i < 16; ++i) {
            int tbl = (i + 2) & 3;
            scratch[i] = SBOX[tbl][state[i] ^ raw_key[(rk_off + 16 + i) % key_len]];
        }
        jrsukd25_diffuse(scratch, state);

        rk_off = (rk_off + 32) % key_len;  /* consumed 2 round keys */
    }

    /* Final round: one more diffusion, then whitening AddRoundKey. */
    jrsukd25_diffuse(state, scratch);
    for (i = 0; i < 16; ++i) {
        out[i] = (uint8_t)(scratch[i] ^ raw_key[(rk_off + i) % key_len]);
    }
}

/* --------------------------------------------------------------------- *
 * Public API: OFB decrypt (== OFB encrypt; XOR-symmetric).              *
 *                                                                       *
 * Per-block recurrence (sub_140004890 @ 0x140004890):                    *
 *   ks_block = E_K(feedback)                                            *
 *   ct       = pt XOR ks_block                                          *
 *   feedback <- ks_block                                                *
 * --------------------------------------------------------------------- */
int ofb_decrypt(const uint8_t *key, size_t key_len, const uint8_t *iv,
                const uint8_t *ct, uint8_t *pt, size_t ct_len)
{
    jrsukd25_key_t ks;
    uint8_t        feedback[16];
    uint8_t        keystream[16];
    size_t         off;
    int            rc;

    if (ct_len == 0) {
        return OFB_DECRYPT_OK;
    }
    if (key == NULL || ct == NULL || pt == NULL) {
        return OFB_DECRYPT_ERR_BADARG;
    }

    rc = jrsukd25_install_key(&ks, key, key_len);
    if (rc != OFB_DECRYPT_OK) {
        if (rc == OFB_DECRYPT_ERR_KEYLEN_UNSUPPORTED) {
            fprintf(stderr,
                    "ofb_decrypt: unsupported key length %zu (need 16 or 32)\n",
                    key_len);
        }
        return rc;
    }

    memcpy(feedback, iv ? iv : IV_CONST_BYTES, 16);

    for (off = 0; off < ct_len; off += 16) {
        size_t block = ct_len - off;
        size_t i;

        if (block > 16) {
            block = 16;
        }

        jrsukd25_encrypt_block(&ks, feedback, keystream);

        for (i = 0; i < block; ++i) {
            pt[off + i] = (uint8_t)(ct[off + i] ^ keystream[i]);
        }

        /* OFB feedback: next round encrypts the previous KEYSTREAM. */
        memcpy(feedback, keystream, 16);
    }

    /* Zero sensitive material on the stack. */
    memset(&ks,       0, sizeof ks);
    memset(feedback,  0, sizeof feedback);
    memset(keystream, 0, sizeof keystream);
    return OFB_DECRYPT_OK;
}

/* --------------------------------------------------------------------- *
 * Self-consistent KAT (NOT vendor-validated).                           *
 *                                                                       *
 * Generated by running THIS implementation on the chosen inputs and     *
 * embedding the resulting ciphertext.  The selftest re-runs the         *
 * implementation and checks bit-for-bit equality, proving the port is   *
 * internally consistent and stable across builds.  It does NOT prove    *
 * agreement with the live JRSUKD25.SYS driver -- only an end-to-end     *
 * test against the actual driver can establish that.                    *
 * --------------------------------------------------------------------- */
#ifdef DECRYPT_SELFTEST

/* Chosen test inputs (do not change without re-deriving KAT_CT). */
static const uint8_t KAT_KEY[16] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
};
static const uint8_t KAT_IV[16] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
};
/* "ABCDEFGHIJKLMNOP" = 0x41..0x50 */
static const uint8_t KAT_PT[16] = {
    0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,
    0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x50
};

/* Captured ciphertext from a self-run of this implementation.
 * Override-capture mode: set CAPTURE_KAT to print the result and skip
 * the equality check (one-shot bootstrap; remove for production). */
static const uint8_t KAT_CT[16] = {
    0x70,0x00,0x61,0x22,0x53,0x83,0x3c,0x21,
    0xb8,0xe8,0x1f,0x0b,0x79,0x43,0x40,0x49
};

static void hexdump(const char *label, const uint8_t *buf, size_t n)
{
    size_t i;
    printf("%s:", label);
    for (i = 0; i < n; ++i) {
        if ((i & 0xF) == 0) {
            printf("\n  ");
        }
        printf("%02x", buf[i]);
    }
    printf("\n");
}

int main(void)
{
    uint8_t ct_buf[16];
    int     rc;
#ifndef CAPTURE_KAT
    uint8_t pt_buf[16];
#endif

    /* Encrypt: PT -> CT.  ofb_decrypt is XOR-symmetric so we can use it
     * for the encrypt direction unchanged. */
    memset(ct_buf, 0, sizeof ct_buf);
    rc = ofb_decrypt(KAT_KEY, sizeof KAT_KEY, KAT_IV,
                     KAT_PT, ct_buf, sizeof KAT_PT);
    if (rc != OFB_DECRYPT_OK) {
        fprintf(stderr, "selftest: encrypt failed rc=%d\n", rc);
        return 1;
    }

#ifdef CAPTURE_KAT
    hexdump("captured CT (paste into KAT_CT)", ct_buf, sizeof ct_buf);
    return 0;
#else
    if (memcmp(ct_buf, KAT_CT, sizeof KAT_CT) != 0) {
        fprintf(stderr, "selftest: KAT ciphertext mismatch\n");
        hexdump("expected", KAT_CT, sizeof KAT_CT);
        hexdump("got",      ct_buf, sizeof ct_buf);
        return 2;
    }

    /* Decrypt: CT -> PT, verify round-trip. */
    memset(pt_buf, 0, sizeof pt_buf);
    rc = ofb_decrypt(KAT_KEY, sizeof KAT_KEY, KAT_IV,
                     KAT_CT, pt_buf, sizeof KAT_CT);
    if (rc != OFB_DECRYPT_OK) {
        fprintf(stderr, "selftest: decrypt failed rc=%d\n", rc);
        return 3;
    }
    if (memcmp(pt_buf, KAT_PT, sizeof KAT_PT) != 0) {
        fprintf(stderr, "selftest: KAT round-trip mismatch\n");
        hexdump("expected PT", KAT_PT, sizeof KAT_PT);
        hexdump("got      PT", pt_buf, sizeof pt_buf);
        return 4;
    }

    /* Bad-arg / key-length guards. */
    rc = ofb_decrypt(NULL, 16, KAT_IV, KAT_CT, pt_buf, 1);
    if (rc != OFB_DECRYPT_ERR_BADARG) {
        fprintf(stderr, "selftest: NULL key did not return BADARG (rc=%d)\n", rc);
        return 5;
    }
    rc = ofb_decrypt(KAT_KEY, 24, KAT_IV, KAT_CT, pt_buf, 1);
    if (rc != OFB_DECRYPT_ERR_KEYLEN_UNSUPPORTED) {
        fprintf(stderr,
                "selftest: 24-byte key did not return -100 (rc=%d)\n", rc);
        return 6;
    }
    rc = ofb_decrypt(KAT_KEY, 16, KAT_IV, KAT_CT, pt_buf, 0);
    if (rc != OFB_DECRYPT_OK) {
        fprintf(stderr, "selftest: ct_len=0 should be no-op (rc=%d)\n", rc);
        return 7;
    }

    /* Test 32-byte key path executes without error. */
    {
        uint8_t key32[32];
        size_t  j;
        for (j = 0; j < 32; ++j) key32[j] = (uint8_t)j;
        rc = ofb_decrypt(key32, 32, KAT_IV, KAT_PT, ct_buf, sizeof KAT_PT);
        if (rc != OFB_DECRYPT_OK) {
            fprintf(stderr, "selftest: 32-byte key encrypt failed rc=%d\n", rc);
            return 8;
        }
    }

    printf("ofb_decrypt selftest: PASS (self-consistent KAT)\n");
    return 0;
#endif /* CAPTURE_KAT */
}

#endif /* DECRYPT_SELFTEST */
