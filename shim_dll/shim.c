/*
 * Minimal companion DLL for the device_session host. Nothing fancy
 * here -- the host loads us so our module name shows up in the
 * loader's in-load-order list, and that's enough for the kernel side
 * to recognise the calling process as one of the cooperating ones.
 *
 * We expose a single placeholder entry point so the linker has
 * something to bind to via the .def file. Future revisions can park
 * real helpers here (telemetry plumbing, version probes, etc.) but
 * for now keeping it empty avoids surprises during load.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

/*
 * Standard DllMain. We don't take a TLS slot, don't touch the loader
 * lock, don't do anything on thread attach/detach. PROCESS_ATTACH
 * just returns TRUE so LoadLibraryW reports success.
 */
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    (void)hinstDLL;
    (void)lpvReserved;

    switch (fdwReason) {
    case DLL_PROCESS_ATTACH:
        /* Disable per-thread callbacks -- we don't need them and it
         * shaves a few microseconds off every CreateThread the host
         * does. */
        DisableThreadLibraryCalls(hinstDLL);
        break;

    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
    default:
        break;
    }

    return TRUE;
}

/*
 * Placeholder companion entry point. The host doesn't actually need
 * to resolve this -- a plain LoadLibraryW is enough for our purposes
 * -- but keeping a named export makes the DLL well-formed and gives
 * tools like dumpbin /exports something readable to show.
 *
 * Returns the interface revision the host should expect. Bump when
 * the (eventual) real surface changes.
 */
__declspec(dllexport) unsigned int __stdcall ShimGetInterfaceRevision(void)
{
    return 1u;
}
