/*
 * index_accessor.c
 *
 * Documented-IOCTL probe for the USB-side control device \\.\JRSUKD25.
 *
 * NOTE: an earlier revision of this tool drove IOCTLs 0x22210C and
 * 0x222110 based on RESEARCH.txt sections [10]/[20].  A fresh decompile
 * of sub_140004A10 in jrsukd25 shows those two codes are NOT in the
 * dispatcher's case table at all - they sit in the gap between
 * 0x2220C8 and 0x222200 and fall through to LABEL_13 with v4 still at
 * its function-entry initializer 0xC0000001 (STATUS_UNSUCCESSFUL).
 * The actual codes are off by 0xC0:
 *
 *      session_key   : 0x22210C in RESEARCH  -> 0x22204C in the binary
 *      indexed_read  : 0x222110 in RESEARCH  -> 0x222050 in the binary
 *
 * In addition, the session-armed flag (byte_1400086AA) is CLEARED by
 * the primary arm/map IOCTL 0x22E0CC, so that one has to run FIRST -
 * before the session-key install - or the indexed-read accessor will
 * just be reset back to disarmed.  The minimum working sequence is:
 *
 *      0x22E0CC  open/map/arm     - allocates the per-session rings,
 *                                   maps the scratch page into the
 *                                   caller, and (importantly) clears
 *                                   byte_1400086AA.
 *      0x22204C  session_key      - registers a 16- or 32-byte key and
 *                                   sets byte_1400086AA = 1 ("armed").
 *      0x222050  indexed_read     - rejected (returns 0xC0000002,
 *                                   STATUS_INVALID_PARAMETER) unless
 *                                   byte_1400086AA != 0.  Reads a
 *                                   DWORD from
 *                                       qword_140009DB0[idx]
 *                                   (4-byte stride), zeroes the slot,
 *                                   and writes the encrypted form
 *                                   back into the system buffer.
 *                                   The driver emits a 1-byte length
 *                                   prefix + payload + 16-byte MAC,
 *                                   total 277 bytes when the payload
 *                                   length stays at the default 260.
 *
 * This utility drives that exact sequence so an operator can pass an
 * index on the command line and watch what the driver hands back.
 * Useful for confirming that the driver loaded, that the CREATE gate
 * accepted us, and that the session-armed state machine behaves the
 * way the disassembly describes.
 *
 * Usage:
 *      index_accessor.exe <hex-index> [count]
 *
 *      <hex-index>   32-bit index, e.g. "5" or "0x05" or "ff".  Read as
 *                    a signed int32 because the driver treats it as one.
 *      [count]       optional, defaults to 1.  When > 1 we call the
 *                    indexed read accessor that many times, walking
 *                    consecutive indices, and print each response.
 *
 * Exit codes:
 *      0   success (the IOCTL sequence completed for every requested
 *          index).
 *      2   could not open \\.\JRSUKD25
 *      3   open_and_map (0x22E0CC) failed
 *      4   session_key  (0x22204C) failed
 *      5   indexed_read (0x222050) failed on at least one index; the
 *          first failure's GetLastError snapshot is printed.
 *
 * Build: cl /W4 /O2 /MT, linked against ..\device_session\out\device_session.lib
 * (see build.bat).
 */

#include "../device_session/device_session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static void hexdump_row(const unsigned char *p, DWORD n)
{
    DWORD i;
    for (i = 0; i < n; ++i) {
        printf("%02x", p[i]);
        if ((i & 0x0f) == 0x0f && i + 1 != n) printf("\n  ");
        else if (i + 1 != n)                  printf(" ");
    }
    printf("\n");
}

/* Parse "5", "0x05", "FF", "-1" etc. into an int32. */
static int parse_index(const char *s, int32_t *out)
{
    char *end = NULL;
    long  v;

    if (!s || !*s) return -1;
    v = strtol(s, &end, 0);
    if (end == s || (end && *end != '\0')) return -1;
    *out = (int32_t)v;
    return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

static void usage(const char *argv0)
{
    fprintf(stderr,
        "usage: %s <hex-index> [count]\n"
        "\n"
        "  <hex-index>  32-bit index passed to IOCTL 0x222050.\n"
        "               Accepts \"5\", \"0x05\", \"ff\", \"-1\".\n"
        "  [count]      optional, default 1.  Number of consecutive\n"
        "               indices to probe, starting at <hex-index>.\n",
        argv0);
}

int main(int argc, char **argv)
{
    int32_t  start_idx;
    long     count = 1;
    DWORD    status;
    device_session *sess = NULL;

    if (argc < 2 || argc > 3) {
        usage(argv[0]);
        return 1;
    }

    if (parse_index(argv[1], &start_idx) != 0) {
        fprintf(stderr, "bad index argument: \"%s\"\n", argv[1]);
        usage(argv[0]);
        return 1;
    }
    if (argc == 3) {
        char *end = NULL;
        count = strtol(argv[2], &end, 0);
        if (end == argv[2] || (end && *end != '\0') || count <= 0) {
            fprintf(stderr, "bad count argument: \"%s\"\n", argv[2]);
            usage(argv[0]);
            return 1;
        }
    }

    /* ---------------------------------------------------------------- */
    /* 1. open \\.\JRSUKD25                                              */
    /*                                                                  */
    /* device_session_open() also runs the companion-DLL preload that   */
    /* makes the driver's CREATE-time process allowlist accept us, so   */
    /* the call below covers both the file-open and the gate.           */
    /* ---------------------------------------------------------------- */
    status = device_session_open(DEVICE_SESSION_TARGET_USB, &sess);
    if (status != 0) {
        fprintf(stderr,
                "open \\\\.\\JRSUKD25 failed: GetLastError=%lu\n",
                status);
        return 2;
    }
    printf("opened \\\\.\\JRSUKD25\n");

    /* ---------------------------------------------------------------- */
    /* 2. 0x22E0CC - open/map/arm (PRIMARY arm)                          */
    /*                                                                  */
    /* This has to run FIRST because it (a) allocates+maps the per-     */
    /* session scratch page and (b) explicitly CLEARS byte_1400086AA.   */
    /* If we ran the session-key install first and then this, we'd      */
    /* lose the armed bit immediately and 0x222050 would come back with */
    /* STATUS_INVALID_PARAMETER (0xC0000002).                           */
    /*                                                                  */
    /* The 8-byte output slot receives the user-mode VA of the mapping  */
    /* the driver hands us; we capture it for the diagnostic print but  */
    /* don't otherwise touch the page from here.                        */
    /* ---------------------------------------------------------------- */
    {
        void *uva = NULL;
        DWORD bytes_ret = 0;

        status = device_session_ioctl(sess, 0x22E0CC,
                                      NULL, 0,
                                      &uva, (DWORD)sizeof(uva),
                                      &bytes_ret);
        if (status != 0) {
            fprintf(stderr,
                    "IOCTL 0x22E0CC (open_and_map) failed: "
                    "GetLastError=%lu\n",
                    status);
            device_session_close(sess);
            return 3;
        }
        printf("IOCTL 0x22E0CC open_and_map OK (uva=%p, bytes=%lu)\n",
               uva, bytes_ret);
    }

    /* ---------------------------------------------------------------- */
    /* 3. 0x22204C - session_key (16 bytes)                              */
    /*                                                                  */
    /* The driver clamps key_len to 16 or 32, copies it into            */
    /* unk_140008714, sets dword_140008814 = len, and most importantly  */
    /* sets byte_1400086AA = 1.  That last write is what unlocks the    */
    /* 0x222050 indexed read accessor.                                  */
    /* ---------------------------------------------------------------- */
    {
        unsigned char key[16];
        DWORD i;
        for (i = 0; i < sizeof(key); ++i) key[i] = (unsigned char)i;

        status = device_session_ioctl(sess, 0x22204C,
                                      key, (DWORD)sizeof(key),
                                      NULL, 0, NULL);
        if (status != 0) {
            fprintf(stderr,
                    "IOCTL 0x22204C (session_key) failed: GetLastError=%lu\n",
                    status);
            device_session_close(sess);
            return 4;
        }
        printf("IOCTL 0x22204C session_key OK (session armed)\n");
    }

    /* ---------------------------------------------------------------- */
    /* 4. 0x222050 - indexed_read                                        */
    /*                                                                  */
    /* Input  = int32 index (4 bytes).                                   */
    /* Output = 1-byte length prefix + payload + 16-byte MAC.  The      */
    /*          driver initializes the payload length to 260, so a      */
    /*          successful call returns 277 bytes total.  Size the      */
    /*          output buffer at 512 bytes to leave generous headroom   */
    /*          in case sub_140002B40 ever bumps the payload length.    */
    /* ---------------------------------------------------------------- */
    {
        int      rc      = 0;
        long     n_done  = 0;
        DWORD    first_failure = 0;
        long     k;

        for (k = 0; k < count; ++k) {
            int32_t       idx = start_idx + (int32_t)k;
            unsigned char out_buf[512];
            DWORD         bytes_ret = 0;

            memset(out_buf, 0, sizeof(out_buf));
            status = device_session_ioctl(sess, 0x222050,
                                          &idx, (DWORD)sizeof(idx),
                                          out_buf, (DWORD)sizeof(out_buf),
                                          &bytes_ret);
            if (status != 0) {
                fprintf(stderr,
                        "IOCTL 0x222050 idx=%d failed: "
                        "GetLastError=%lu\n",
                        (int)idx, status);
                if (rc == 0) {
                    rc = 5;
                    first_failure = status;
                }
                continue;
            }
            printf("idx=0x%08x (%d) bytes=%lu\n  ",
                   (unsigned)idx, (int)idx, bytes_ret);
            hexdump_row(out_buf,
                        bytes_ret <= sizeof(out_buf)
                            ? bytes_ret
                            : (DWORD)sizeof(out_buf));
            ++n_done;
        }

        printf("\n%ld/%ld index reads completed\n", n_done, count);

        device_session_close(sess);
        if (rc != 0) {
            fprintf(stderr,
                    "first failure GetLastError=%lu\n",
                    first_failure);
            return rc;
        }
        return 0;
    }
}
