/*
 * host_loader.c
 *
 * Small launcher that brings up a session against the two character devices
 * the input stack exposes. The shim module passed on argv[1] is loaded into
 * our address space first so the device's open path finds the expected module
 * name in our PEB loader list and lets the CREATE complete.
 *
 * Build: cl /W4 /O2 /MT host_loader.c
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

static const wchar_t kDeviceA[] = L"\\\\.\\JRSKD24";
static const wchar_t kDeviceB[] = L"\\\\.\\JRSUKD25";

/* Open one device with the access rights the input stack expects and
 * print a single status line. Returns 0 on success, 1 otherwise so the
 * caller can fold both results into a final exit code. */
static int open_one_device(const wchar_t *path)
{
    HANDLE h;
    DWORD  err;

    h = CreateFileW(path,
                    GENERIC_READ | GENERIC_WRITE,
                    0,                       /* no share - matches single-handle carrier */
                    NULL,
                    OPEN_EXISTING,
                    0,
                    NULL);

    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        wprintf(L"%s : handle=INVALID_HANDLE_VALUE  GetLastError=%lu (0x%08lX)\n",
                path, err, err);
        return 1;
    }

    /* Keep the handle alive until process exit - the driver tracks a single
     * open-handle counter and we want the session to remain visible for any
     * follow-on tool that inspects the device. */
    wprintf(L"%s : handle=0x%p  GetLastError=0 (open OK)\n", path, h);
    return 0;
}

int wmain(int argc, wchar_t **argv)
{
    HMODULE hShim;
    DWORD   loadErr;
    int     rcA;
    int     rcB;

    if (argc < 2) {
        fwprintf(stderr,
                 L"usage: host_loader.exe <shim_dll_path>\n"
                 L"  loads the shim DLL into this process, then opens\n"
                 L"  %s and %s\n",
                 kDeviceA, kDeviceB);
        return 2;
    }

    /* Pull the shim into our address space. The device's open-path module
     * walk reads InLoadOrderModuleList off our PEB Ldr and substring-matches
     * each FullDllName entry. The shim only has to LIVE here - we never
     * call into it. */
    hShim = LoadLibraryW(argv[1]);
    if (hShim == NULL) {
        loadErr = GetLastError();
        fwprintf(stderr,
                 L"LoadLibraryW(\"%s\") failed: GetLastError=%lu (0x%08lX)\n",
                 argv[1], loadErr, loadErr);
        return 3;
    }
    wprintf(L"shim loaded: %s  base=0x%p\n", argv[1], (void *)hShim);

    /* One line per device, in the documented order. */
    rcA = open_one_device(kDeviceA);
    rcB = open_one_device(kDeviceB);

    /* Non-zero exit only if both devices refused us - opening either one
     * already proves the CREATE path accepted our module list. */
    if (rcA != 0 && rcB != 0)
        return 1;
    return 0;
}
