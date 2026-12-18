// Transparent System32\wtsapi32.dll proxy + Chrome browser-main-process DllMain entry.
// wtsapi32.dll is not in KnownDLLs and is only delay-loaded by chrome.dll in the browser
// main process, avoiding CIG conflicts in sandboxed child processes.

#include <windows.h>

#include <cstring>
#include <cwchar>

#include "version.h"

void StartPre23MenusPatch(HMODULE selfMod);

namespace {

INIT_ONCE g_realWtsOnce = INIT_ONCE_STATIC_INIT;
HMODULE g_realWtsMod = nullptr;

bool IsChromeBrowserMainProcess() {
    wchar_t exePath[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) == 0) return false;
    const wchar_t* baseName = wcsrchr(exePath, L'\\');
    baseName = baseName ? (baseName + 1) : exePath;
    if (_wcsicmp(baseName, mod_meta::kChromeExeName) != 0) return false;

    const wchar_t* cmd = GetCommandLineW();
    if (!cmd) return false;
    return !wcsstr(cmd, L"--type=") && !wcsstr(cmd, L"--remote-debugging-pipe");
}

}  // namespace

extern "C" {
#define X(name) void* g_real_##name = nullptr;
#include "wtsapi32_exports.inc"
#undef X
}

static BOOL CALLBACK InitRealWtsOnceCallback(PINIT_ONCE, PVOID, PVOID*) {
    wchar_t sysDir[MAX_PATH] = {};
    UINT len = GetSystemDirectoryW(sysDir, MAX_PATH);
    constexpr wchar_t kSuffix[] = L"\\wtsapi32.dll";
    constexpr size_t kSuffixChars = sizeof(kSuffix) / sizeof(wchar_t);
    if (len == 0 || len + kSuffixChars > MAX_PATH) return TRUE;
    std::memcpy(sysDir + len, kSuffix, sizeof(kSuffix));

    g_realWtsMod = LoadLibraryW(sysDir);
    if (!g_realWtsMod) return TRUE;

#define X(name) g_real_##name = reinterpret_cast<void*>(GetProcAddress(g_realWtsMod, #name));
#include "wtsapi32_exports.inc"
#undef X
    return TRUE;
}

extern "C" void EnsureRealWtsLoaded() {
    InitOnceExecuteOnce(&g_realWtsOnce, InitRealWtsOnceCallback, nullptr, nullptr);
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        if (IsChromeBrowserMainProcess()) {
            StartPre23MenusPatch(hinstDLL);
        }
    } else if (fdwReason == DLL_PROCESS_DETACH && !lpvReserved) {
        if (g_realWtsMod) {
            FreeLibrary(g_realWtsMod);
            g_realWtsMod = nullptr;
        }
    }
    return TRUE;
}
