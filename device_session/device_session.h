/*
 * device_session.h
 *
 * Thin wrapper around the two control devices exposed by the vendor's
 * keyboard stack: \\.\JRSKD24 (PS/2 side) and \\.\JRSUKD25 (USB side).
 *
 * The library just owns a HANDLE + a DeviceIoControl wrapper.  The
 * convenience helpers below each cover one entry in the dispatcher's
 * IOCTL table so callers do not have to remember the exact codes
 * and the buffer-size quirks of each one.
 *
 * Return convention everywhere:
 *      0                 -> success
 *      Win32 error code  -> failure (GetLastError snapshot)
 */

#ifndef DEVICE_SESSION_H
#define DEVICE_SESSION_H

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <windows.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* opaque session                                                      */
/* ------------------------------------------------------------------ */

typedef struct device_session device_session;

/* Which control device this session talks to. */
typedef enum {
    DEVICE_SESSION_TARGET_PS2  = 0,   /* \\.\JRSKD24  */
    DEVICE_SESSION_TARGET_USB  = 1    /* \\.\JRSUKD25 */
} device_session_target;

/* ------------------------------------------------------------------ */
/* core lifecycle + raw call                                           */
/* ------------------------------------------------------------------ */

/*
 * device_session_open
 *      Open one of the two control devices with GENERIC_READ|WRITE.
 *      out_sess receives an owned session pointer on success.
 */
DWORD device_session_open(device_session_target target, device_session **out_sess);

/*
 * device_session_close
 *      Free the session and CloseHandle the underlying device.
 *      Safe to call with NULL.
 */
void  device_session_close(device_session *sess);

/*
 * device_session_handle
 *      Borrow the raw HANDLE.  Don't CloseHandle it.
 */
HANDLE device_session_handle(device_session *sess);

/*
 * device_session_ioctl
 *      Direct DeviceIoControl pass-through.  All driver IOCTLs are
 *      METHOD_BUFFERED so the kernel copies in_buf in and copies the
 *      system buffer back to out_buf on the way home.
 *
 *      bytes_returned is optional (may be NULL).
 */
DWORD device_session_ioctl(device_session *sess,
                           DWORD          ioctl_code,
                           const void    *in_buf,  DWORD in_len,
                           void          *out_buf, DWORD out_len,
                           DWORD         *bytes_returned);

/* ------------------------------------------------------------------ */
/* JRSKD24 convenience wrappers (PS/2 side)                            */
/*                                                                     */
/* Names describe the mechanism the IOCTL drives, not the abuse.       */
/* ------------------------------------------------------------------ */

/* 0x222040 / 0x22E018 - arm + map.
 *   in_pair is two DWORDs (tag, cookie), copied to the driver's
 *   tag/cookie globals.  If out_addr != NULL, the driver writes the
 *   kernel-VA it produced for its scratch page there.
 *
 *   Primitive unlocked: per-session scratch page mapped into the
 *   caller, used by the keystroke-record path.
 */
DWORD ps2_arm_and_map(device_session *sess,
                      const uint32_t  in_pair[2],
                      void          **out_addr);

/* 0x22204C - install per-session key.
 *   key_len must be 16 or 32 (AES-128/AES-256).
 *
 *   Primitive: registers the AES key the keyboard-record encryption
 *   stage will use.
 */
DWORD ps2_install_session_key(device_session *sess,
                              const void     *key,
                              DWORD           key_len);

/* 0x222050 - read sealed keystroke by index.
 *   idx is a raw 32-bit slot index into qword_1400083A0[].  The
 *   driver returns a 0x115-byte record (sealed scancode + tail).
 *
 *   Primitive: pulls one queued keystroke record out of the driver.
 */
DWORD ps2_read_sealed_keystroke(device_session *sess,
                                int32_t         idx,
                                void           *out_record_277b);

/* 0x222054 - arm secondary capture gate. */
DWORD ps2_arm_secondary_capture(device_session *sess, int32_t flag);

/* 0x222088 / 0x2220C8 - arm primary capture gate. */
DWORD ps2_arm_primary_capture(device_session *sess, int32_t flag);

/* 0x222094 - copy keyboard-record datapoint.
 *   Driver writes a DWORD header then 0x100 bytes of the
 *   competitor-driver-name area at user+4.  Total returned = 0x104.
 *
 *   Primitive: reads the snapshot block the driver keeps after the
 *   kbdclass hook install.
 */
DWORD ps2_read_keyboard_datapoint(device_session *sess,
                                  void           *out_260b);

/* 0x222098 - one DWORD kernel write to dword_14000668C.
 *   Driver does: if (*user != 0) global = *user;
 */
DWORD ps2_write_global_mode(device_session *sess, uint32_t value);

/* 0x22209C - re-arm + copy datapoint.  Same shape as 0x222094. */
DWORD ps2_rearm_and_copy_datapoint(device_session *sess,
                                   void           *out_260b);

/* 0x222344 - one DWORD write to dword_140007B48. */
DWORD ps2_write_mode_b(device_session *sess, uint32_t value);

/* 0x22E408 - mode override (same global as 0x222344). */
DWORD ps2_mode_override(device_session *sess, uint32_t value);

/* No-op IOCTLs (return 0).  Useful for handle/ping testing. */
DWORD ps2_ping_22E000(device_session *sess);
DWORD ps2_ping_22E004(device_session *sess);
DWORD ps2_ping_22E00C(device_session *sess);
DWORD ps2_ping_22E0C4(device_session *sess);

/* ------------------------------------------------------------------ */
/* JRSUKD25 convenience wrappers (USB filter side)                     */
/* ------------------------------------------------------------------ */

/* 0x22E0CC - open/map (primary arm-or install).
 *   Builds an MDL over the driver's user-mappable page and writes the
 *   kernel-VA back at user[0] when OutputBufferLength == 8.
 *
 *   Primitive: per-session shared page mapped into the caller.
 */
DWORD usb_open_and_map(device_session *sess, void **out_addr);

/* 0x22E400 - write dword_140008704. */
DWORD usb_write_global_704(device_session *sess, uint32_t value);

/* 0x22E404 - arm target flag (dword_1400086E4). */
DWORD usb_arm_target_flag(device_session *sess, uint32_t value);

/* 0x22E408 - read encrypted keystroke buffer.
 *   Driver writes a 17 + N byte record at user; N is the current
 *   queued length (dword_140008970).  Caller should size out_buf
 *   generously (e.g. 0x1000) to be safe.
 *
 *   Primitive: drains queued sealed keystrokes from the USB side.
 */
DWORD usb_read_encrypted_keystrokes(device_session *sess,
                                    void           *out_buf,
                                    DWORD           out_buf_len,
                                    DWORD          *bytes_returned);

/* 0x22E024 - read driver state DWORD (dword_140008688 attached count). */
DWORD usb_read_driver_state(device_session *sess, uint32_t *out_state);

/* 0x22E018 / 0x22E004 - no-op / ping. */
DWORD usb_ping_22E018(device_session *sess);
DWORD usb_ping_22E004(device_session *sess);

/* 0x222200 - session init.
 *   Copies 40 bytes from user into xmmword_1400086B0, xmmword_1400086C0,
 *   and qword_1400086D0.  If qword_1400086D0 was NULL the driver also
 *   ExAllocatePoolWithTag(PagedPool, len_field, 'CkeK') and copies
 *   user+32..user+32+len into it.
 *
 *   Primitive: per-session state install (carries an arbitrary-size
 *   pool allocation as a side-effect).
 */
DWORD usb_session_init(device_session *sess, const void *in_40b);

/* 0x22210C - session key.
 *   key_len is clamped to 16 or 32.
 *
 *   Primitive: installs the per-session AES key used by 0x22E408.
 */
DWORD usb_install_session_key(device_session *sess,
                              const void     *key,
                              DWORD           key_len);

/* 0x222110 - indexed kernel read + zero.
 *   idx selects a DWORD inside qword_140009DB0[].  Driver reads, zeroes
 *   the slot, encrypts the read value and writes it back to the caller.
 *
 *   Primitive: indexed read accessor over the driver's decoy pool.
 */
DWORD usb_indexed_pool_read(device_session *sess,
                            int32_t         idx,
                            void           *out_buf,
                            DWORD           out_buf_len,
                            DWORD          *bytes_returned);

/* 0x222114 - arm pass-through (byte_14000868C). */
DWORD usb_arm_passthrough(device_session *sess, uint32_t flag);

/* 0x222150 - identify / walk.
 *   in_name is a NUL-terminated ASCII driver name.  If its length > 3
 *   and the USB-host hook flag is clear, the driver installs the
 *   IRP_MJ_INTERNAL_DEVICE_CONTROL hook over the named USB host driver.
 *
 *   Primitive: triggers USB-host hook install for a given driver name.
 */
DWORD usb_identify_walk(device_session *sess, const char *driver_name);

/* 0x222154 - status read+write.  Returns a single DWORD status. */
DWORD usb_status_read_write(device_session *sess, uint32_t *out_status);

/* 0x222180 - status read (same as 0x222154 without the write phase). */
DWORD usb_status_read(device_session *sess, uint32_t *out_status);

/* 0x222188 - arm bypass (byte_1400086A9). */
DWORD usb_arm_bypass(device_session *sess, uint32_t flag);

#ifdef __cplusplus
}
#endif

#endif /* DEVICE_SESSION_H */
