/*
 * device_session_cli.c
 *
 * Tiny REPL for poking the two control devices.  Line grammar:
 *
 *      <code-hex> [in=<hex bytes>] [out=<decimal byte count>]
 *
 * Examples:
 *      > 22E0CC out=8
 *      > 22204C in=00112233445566778899AABBCCDDEEFF
 *      > 222098 in=01000000
 *      > 222110 in=05000000 out=64
 *
 * Other line commands:
 *      open ps2 | open usb       - switch active device
 *      close                     - close current handle
 *      help                      - show the cheat sheet
 *      quit | exit               - bye
 *
 * Status + output bytes get printed; that's it.  Sleepy little tool.
 */

#include "device_session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_BUF 0x4000

static device_session *g_sess     = NULL;
static device_session_target g_target = DEVICE_SESSION_TARGET_USB;

/* ------------------------------------------------------------------ */

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

/* Parse a hex string (skipping whitespace/colons) into buf.
 * Returns number of bytes written, or -1 on bad input. */
static int parse_hex(const char *s, unsigned char *buf, int cap)
{
    int n = 0;
    while (*s) {
        if (isspace((unsigned char)*s) || *s == ':' || *s == '-') {
            s++;
            continue;
        }
        int hi = hex_nibble(*s++);
        if (hi < 0) return -1;
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) return -1;
        int lo = hex_nibble(*s++);
        if (lo < 0) return -1;
        if (n >= cap) return -1;
        buf[n++] = (unsigned char)((hi << 4) | lo);
    }
    return n;
}

static void print_hex(const unsigned char *buf, DWORD n)
{
    DWORD i;
    for (i = 0; i < n; i++) {
        printf("%02X", buf[i]);
        if ((i & 0xF) == 0xF) {
            putchar('\n');
        } else if ((i & 0x3) == 0x3) {
            putchar(' ');
        }
    }
    if (n & 0xF) {
        putchar('\n');
    }
}

static const char *target_name(device_session_target t)
{
    return t == DEVICE_SESSION_TARGET_PS2 ? "JRSKD24" : "JRSUKD25";
}

static void close_sess(void)
{
    if (g_sess) {
        device_session_close(g_sess);
        g_sess = NULL;
    }
}

static int ensure_open(void)
{
    if (g_sess) return 0;
    DWORD rc = device_session_open(g_target, &g_sess);
    if (rc != 0) {
        fprintf(stderr, "open %s failed: %lu\n", target_name(g_target), rc);
        return -1;
    }
    printf("opened \\\\.\\%s\n", target_name(g_target));
    return 0;
}

static void cmd_help(void)
{
    puts("Commands:");
    puts("  open ps2|usb              switch device (closes any current handle)");
    puts("  close                     close current device handle");
    puts("  <hex> [in=<hex>] [out=N]  send raw IOCTL on the open device");
    puts("  help                      this");
    puts("  quit                      exit");
    puts("");
    puts("Example:");
    puts("  > open usb");
    puts("  > 22E0CC out=8");
    puts("  > 22204C in=00112233445566778899AABBCCDDEEFF");
}

/* ------------------------------------------------------------------ */

static void handle_ioctl_line(char *line)
{
    /* First token is the code (hex). */
    char *p = line;
    while (*p && isspace((unsigned char)*p)) p++;
    if (!*p) return;

    char *code_tok = p;
    while (*p && !isspace((unsigned char)*p)) p++;
    if (*p) *p++ = '\0';

    /* Parse code. */
    char *end = NULL;
    unsigned long code = strtoul(code_tok, &end, 16);
    if (end == code_tok) {
        fprintf(stderr, "bad ioctl code: %s\n", code_tok);
        return;
    }

    unsigned char in_buf[MAX_BUF];
    int           in_len  = 0;
    DWORD         out_len = 0;

    while (*p) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;

        if (strncmp(p, "in=", 3) == 0) {
            p += 3;
            char *start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            char save = *p;
            *p = '\0';
            in_len = parse_hex(start, in_buf, MAX_BUF);
            *p = save;
            if (in_len < 0) {
                fprintf(stderr, "bad hex in in=\n");
                return;
            }
        } else if (strncmp(p, "out=", 4) == 0) {
            p += 4;
            char *start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            char save = *p;
            *p = '\0';
            out_len = (DWORD)strtoul(start, NULL, 0);
            *p = save;
            if (out_len > MAX_BUF) {
                fprintf(stderr, "out= too large (max %d)\n", MAX_BUF);
                return;
            }
        } else {
            /* Unknown token - skip to next whitespace and warn. */
            char *start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            fprintf(stderr, "ignored token: %.*s\n", (int)(p - start), start);
        }
    }

    if (ensure_open() != 0) return;

    unsigned char out_buf[MAX_BUF];
    DWORD         br = 0;
    DWORD         rc = device_session_ioctl(g_sess,
                                            (DWORD)code,
                                            in_len ? in_buf : NULL,
                                            (DWORD)in_len,
                                            out_len ? out_buf : NULL,
                                            out_len,
                                            &br);
    printf("ioctl 0x%08lX -> status=%lu (%s) bytes_returned=%lu\n",
           code, rc, rc == 0 ? "OK" : "ERR", br);
    if (rc == 0 && br > 0) {
        DWORD n = br > out_len ? out_len : br;
        print_hex(out_buf, n);
    }
}

static int handle_meta(char *line)
{
    /* Returns 1 if the line was handled here. */
    if (strncmp(line, "open ", 5) == 0) {
        char *arg = line + 5;
        while (*arg && isspace((unsigned char)*arg)) arg++;
        if (strncmp(arg, "ps2", 3) == 0) {
            close_sess();
            g_target = DEVICE_SESSION_TARGET_PS2;
            ensure_open();
        } else if (strncmp(arg, "usb", 3) == 0) {
            close_sess();
            g_target = DEVICE_SESSION_TARGET_USB;
            ensure_open();
        } else {
            fprintf(stderr, "open: expected ps2 or usb\n");
        }
        return 1;
    }
    if (strcmp(line, "close") == 0) {
        close_sess();
        puts("closed");
        return 1;
    }
    if (strcmp(line, "help") == 0 || strcmp(line, "?") == 0) {
        cmd_help();
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (strcmp(argv[1], "ps2") == 0) g_target = DEVICE_SESSION_TARGET_PS2;
        else if (strcmp(argv[1], "usb") == 0) g_target = DEVICE_SESSION_TARGET_USB;
    }

    printf("device_session CLI - target=%s\n", target_name(g_target));
    puts("type 'help' for commands, 'quit' to exit");

    char line[2048];
    for (;;) {
        printf("> ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) {
            break;
        }
        /* trim trailing newline + trailing whitespace */
        size_t n = strlen(line);
        while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r' ||
                         line[n-1] == ' '  || line[n-1] == '\t')) {
            line[--n] = '\0';
        }
        /* trim leading whitespace */
        char *start = line;
        while (*start && isspace((unsigned char)*start)) start++;
        if (!*start) continue;

        if (strcmp(start, "quit") == 0 || strcmp(start, "exit") == 0) {
            break;
        }
        if (handle_meta(start)) {
            continue;
        }
        handle_ioctl_line(start);
    }

    close_sess();
    return 0;
}
