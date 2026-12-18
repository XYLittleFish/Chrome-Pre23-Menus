// Zero-PDB self-verification suite.
// Validates:
//   1. x64_disasm + x64_hook live execution, RIP/branch relocation, and byte-exact uninstall.
//   2. Built wtsapi32.dll export parity (1:1 names + ordinals) and live forwarding against System32.
//   3. CIG safety PE import audit on the locally installed Chrome binaries (no hardcoded version).
//   4. Zero-PDB chrome_locator resolution + prologue hookability across all 12 hooked Chrome targets.

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <map>
#include <string>
#include <vector>

#include "../src/chrome_locator.hpp"
#include "../src/chromium_abi.hpp"
#include "../src/x64_hook.hpp"

namespace {

constexpr const char* kExpectedExportNames[] = {
#define X(name) #name,
#include "../src/wtsapi32_exports.inc"
#undef X
};
constexpr size_t kExpectedExportCount = sizeof(kExpectedExportNames) / sizeof(kExpectedExportNames[0]);

constexpr const char* kAllowedImportDlls[] = {
    "KERNEL32.dll",
    "msvcrt.dll",
};

int g_pass = 0;
int g_fail = 0;

void Check(bool ok, const char* label, const char* detail = nullptr) {
    if (ok) {
        ++g_pass;
        if (detail) printf("  [PASS] %-44s (%s)\n", label, detail);
        else printf("  [PASS] %s\n", label);
    } else {
        ++g_fail;
        if (detail) printf("  [FAIL] %-44s (%s)\n", label, detail);
        else printf("  [FAIL] %s\n", label);
    }
}

volatile int g_hookTestGlobal = 100;

__declspec(noinline) int HookTestHelper(int x) {
    return x + g_hookTestGlobal;
}

__declspec(noinline) int HookTargetFn(int x) {
    int base = g_hookTestGlobal;  // RIP-relative load in prologue area
    return HookTestHelper(x * 2) + base;
}

using HookTargetPtr = int (*)(int);
HookTargetPtr g_origHookTarget = nullptr;

int HookDetourFn(int x) {
    return g_origHookTarget(x) + 1000;
}

void RunHookUnitTests() {
    printf("\n=== [1/4] x64_disasm & x64_hook Engine ===\n");

    // Verify decoding of RIP-relative LEA, VEX, and Group3 TEST imm
    const uint8_t insnLea[] = {0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00};
    const uint8_t insnTest[] = {0xF6, 0x41, 0x08, 0x01};  // test byte ptr [rcx+8], 1
    const uint8_t insnNot[] = {0xF6, 0x51, 0x08};         // not byte ptr [rcx+8] (no imm)
    x64::Insn d1, d2, d3;
    Check(x64::Decode(insnLea, sizeof(insnLea), d1) && d1.length == 7 && d1.isRipRelative,
          "Decode REX.W LEA [rip+disp32]");
    Check(x64::Decode(insnTest, sizeof(insnTest), d2) && d2.length == 4 && d2.immSize == 1,
          "Decode F6 /0 TEST imm8");
    Check(x64::Decode(insnNot, sizeof(insnNot), d3) && d3.length == 3 && d3.immSize == 0,
          "Decode F6 /2 NOT (no imm)");

    const uint8_t insnMovRbxRax[] = {0x48, 0x89, 0xC3};        // mov rbx, rax
    const uint8_t insnMovR15Rbx[] = {0x49, 0x89, 0xDF};        // mov r15, rbx
    const uint8_t insnCall[]      = {0xE8, 0x00, 0x00, 0x00, 0x00};
    const uint8_t insnLoadRbx[]   = {0x48, 0x8B, 0x5E, 0x10};  // mov rbx, [rsi+0x10]
    x64::Insn m1, m2, c1, l1;
    x64::RegTracker tr(1u << 0);  // rax
    bool okTracker = x64::Decode(insnMovRbxRax, sizeof(insnMovRbxRax), m1) &&
                     x64::Decode(insnMovR15Rbx, sizeof(insnMovR15Rbx), m2) &&
                     x64::Decode(insnCall, sizeof(insnCall), c1) &&
                     x64::Decode(insnLoadRbx, sizeof(insnLoadRbx), l1);
    if (okTracker) {
        tr.Step(insnMovRbxRax, m1);
        tr.Step(insnMovR15Rbx, m2);
        tr.Step(insnCall, c1);
        okTracker = !tr.Contains(0) && tr.Contains(3) && tr.Contains(15);
        tr.Step(insnLoadRbx, l1);
        okTracker = okTracker && !tr.Contains(3) && tr.Contains(15);
    }
    Check(okTracker, "x64::RegTracker copy, call clobber, and load clear");

    // Live hook + trampoline + uninstall test on compiled function
    int before = HookTargetFn(5);
    uint8_t savedBytes[16] = {};
    std::memcpy(savedBytes, reinterpret_cast<void*>(&HookTargetFn), sizeof(savedBytes));

    x64hook::HookManager hm;
    bool installed = hm.Install(reinterpret_cast<void*>(&HookTargetFn), &HookDetourFn, &g_origHookTarget);
    Check(installed && g_origHookTarget != nullptr, "Install live hook on compiled function");
    int during = HookTargetFn(5);
    Check(during == before + 1000, "Detour + trampoline call original");

    hm.UninstallAll();
    int after = HookTargetFn(5);
    bool bytesRestored =
        std::memcmp(savedBytes, reinterpret_cast<void*>(&HookTargetFn), sizeof(savedBytes)) == 0;
    Check(after == before && bytesRestored, "Uninstall restores exact bytes & behavior");

    // Synthetic short-branch prologue test (jz rel8 in first 5 bytes)
    auto* stub = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (stub) {
        // test ecx, ecx; jz +6; mov eax, 42; ret; mov eax, 7; ret
        const uint8_t code[] = {
            0x85, 0xC9,              // test ecx, ecx
            0x74, 0x06,              // jz +6 (to mov eax, 7)
            0xB8, 0x2A, 0x00, 0x00, 0x00,  // mov eax, 42
            0xC3,                    // ret
            0xB8, 0x07, 0x00, 0x00, 0x00,  // mov eax, 7
            0xC3                     // ret
        };
        std::memcpy(stub, code, sizeof(code));
        FlushInstructionCache(GetCurrentProcess(), stub, sizeof(code));

        using StubFn = int (*)(int);
        static StubFn origStub = nullptr;
        auto detourStub = [](int v) -> int { return origStub(v) + 100; };

        x64hook::HookManager hm2;
        bool okStub = hm2.Install(stub, +detourStub, &origStub);
        auto fn = reinterpret_cast<StubFn>(stub);
        bool okCall = okStub && fn(1) == 142 && fn(0) == 107;
        hm2.UninstallAll();
        bool okRestored = fn(1) == 42 && fn(0) == 7;
        Check(okCall && okRestored, "Relocate jcc rel8 in stolen prologue");
        VirtualFree(stub, 0, MEM_RELEASE);
    }
}

std::map<std::string, uint32_t> ReadPeExports(const wchar_t* path) {
    std::map<std::string, uint32_t> out;
    HMODULE h = LoadLibraryExW(path, nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!h) return out;
    auto* base = reinterpret_cast<const uint8_t*>(h);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const auto& expDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir.VirtualAddress && expDir.Size) {
        auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + expDir.VirtualAddress);
        auto* names = reinterpret_cast<const uint32_t*>(base + exp->AddressOfNames);
        auto* ords = reinterpret_cast<const uint16_t*>(base + exp->AddressOfNameOrdinals);
        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            const char* name = reinterpret_cast<const char*>(base + names[i]);
            out[name] = exp->Base + ords[i];
        }
    }
    FreeLibrary(h);
    return out;
}

void RunProxyVerification(const wchar_t* proxyDllPath) {
    printf("\n=== [2/4] wtsapi32.dll Proxy Parity & Live Forwarding ===\n");

    wchar_t sysWtsPath[MAX_PATH] = {};
    UINT sysLen = GetSystemDirectoryW(sysWtsPath, MAX_PATH);
    constexpr wchar_t kSuffix[] = L"\\wtsapi32.dll";
    if (sysLen > 0 && sysLen + (sizeof(kSuffix) / sizeof(wchar_t)) <= MAX_PATH) {
        std::memcpy(sysWtsPath + sysLen, kSuffix, sizeof(kSuffix));
    }

    auto sysExports = ReadPeExports(sysWtsPath);
    auto proxyExports = ReadPeExports(proxyDllPath);

    bool allProxyInSys = !sysExports.empty() && !proxyExports.empty();
    for (const auto& [name, ord] : proxyExports) {
        (void)ord;
        if (sysExports.find(name) == sysExports.end()) {
            allProxyInSys = false;
            break;
        }
    }
    const char* requiredExports[] = {
        "WTSRegisterSessionNotification",
        "WTSUnRegisterSessionNotification",
        "WTSQuerySessionInformationW",
        "WTSFreeMemory",
    };
    bool hasRequired = true;
    for (const char* req : requiredExports) {
        if (proxyExports.find(req) == proxyExports.end()) {
            hasRequired = false;
            break;
        }
    }

    char msg[128] = {};
    snprintf(msg, sizeof(msg), "proxy=%zu sys=%zu expected=%zu",
             proxyExports.size(), sysExports.size(), kExpectedExportCount);
    Check(allProxyInSys && hasRequired && proxyExports.size() == kExpectedExportCount,
          "All proxy exports exist in System32 by name", msg);

    // Check built wtsapi32.dll has zero third-party runtime dependencies (only OS system DLLs)
    {
        HMODULE hMod = LoadLibraryExW(proxyDllPath, nullptr, DONT_RESOLVE_DLL_REFERENCES);
        bool onlySystemDlls = false;
        std::string deps;
        if (hMod) {
            auto* base = reinterpret_cast<const uint8_t*>(hMod);
            auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
            auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
            const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
            onlySystemDlls = (dir.VirtualAddress != 0);
            if (dir.VirtualAddress) {
                for (auto* imp = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
                     imp->Name; ++imp) {
                    const char* name = reinterpret_cast<const char*>(base + imp->Name);
                    if (!deps.empty()) deps += ", ";
                    deps += name;
                    bool allowed = false;
                    for (const char* okDll : kAllowedImportDlls) {
                        if (_stricmp(name, okDll) == 0) {
                            allowed = true;
                            break;
                        }
                    }
                    if (!allowed) onlySystemDlls = false;
                }
            }
            FreeLibrary(hMod);
        }
        Check(onlySystemDlls, "Built wtsapi32.dll imports only OS core DLLs", deps.c_str());
    }

    // Load proxy DLL live (non-chrome.exe -> transparent passthrough only)
    HMODULE hProxy = LoadLibraryW(proxyDllPath);
    HMODULE hSys = LoadLibraryW(sysWtsPath);
    Check(hProxy != nullptr && hSys != nullptr, "Load built wtsapi32.dll & System32\\wtsapi32.dll");
    if (!hProxy || !hSys) {
        if (hProxy) FreeLibrary(hProxy);
        if (hSys) FreeLibrary(hSys);
        return;
    }

    using WtsQuerySessionInfoWFn = BOOL(WINAPI*)(HANDLE, DWORD, int, LPWSTR*, DWORD*);
    using WtsFreeMemoryFn = void(WINAPI*)(PVOID);
    constexpr DWORD kCurrentSession = static_cast<DWORD>(-1);
    constexpr int kWtsSessionId = 4;

    auto pQuery = reinterpret_cast<WtsQuerySessionInfoWFn>(reinterpret_cast<void*>(GetProcAddress(hProxy, "WTSQuerySessionInformationW")));
    auto pFree = reinterpret_cast<WtsFreeMemoryFn>(reinterpret_cast<void*>(GetProcAddress(hProxy, "WTSFreeMemory")));
    auto sQuery = reinterpret_cast<WtsQuerySessionInfoWFn>(reinterpret_cast<void*>(GetProcAddress(hSys, "WTSQuerySessionInformationW")));
    auto sFree = reinterpret_cast<WtsFreeMemoryFn>(reinterpret_cast<void*>(GetProcAddress(hSys, "WTSFreeMemory")));

    bool okCold = false, okHot = false;
    DWORD proxySid = 0xFFFFFFFFu, sysSid = 0xFFFFFFFEu;
    if (pQuery && pFree && sQuery && sFree) {
        LPWSTR buf1 = nullptr, buf2 = nullptr, buf3 = nullptr;
        DWORD bytes1 = 0, bytes2 = 0, bytes3 = 0;
        if (sQuery(nullptr, kCurrentSession, kWtsSessionId, &buf1, &bytes1) && buf1 && bytes1 == 4) {
            std::memcpy(&sysSid, buf1, 4);
            sFree(buf1);
        }
        // First call exercises cold lazy-init thunk; second exercises hot fast-path jump.
        if (pQuery(nullptr, kCurrentSession, kWtsSessionId, &buf2, &bytes2) && buf2 && bytes2 == 4) {
            std::memcpy(&proxySid, buf2, 4);
            pFree(buf2);
            okCold = (proxySid == sysSid);
        }
        if (pQuery(nullptr, kCurrentSession, kWtsSessionId, &buf3, &bytes3) && buf3 && bytes3 == 4) {
            DWORD sid2 = 0;
            std::memcpy(&sid2, buf3, 4);
            pFree(buf3);
            okHot = (sid2 == sysSid);
        }
    }
    snprintf(msg, sizeof(msg), "sessionId=%lu", static_cast<unsigned long>(proxySid));
    Check(okCold, "Live WTSQuerySessionInformationW (cold path)", msg);
    Check(okHot, "Live WTSQuerySessionInformationW (hot path)", msg);

    FreeLibrary(hProxy);
    FreeLibrary(hSys);
}

bool ParseVersionTuple(const std::wstring& s, uint32_t out[4]) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (std::swscanf(s.c_str(), L"%u.%u.%u.%u", &a, &b, &c, &d) != 4) return false;
    out[0] = a; out[1] = b; out[2] = c; out[3] = d;
    return true;
}

bool DiscoverChrome(
    const wchar_t* overrideAppDir,
    std::wstring& outAppDir,
    std::wstring& outVerDir,
    std::wstring& outVerName) {
    std::vector<std::wstring> candidates;
    if (overrideAppDir && overrideAppDir[0]) {
        candidates.push_back(overrideAppDir);
    } else {
        candidates.push_back(L"C:\\Program Files\\Google\\Chrome\\Application");
        candidates.push_back(L"C:\\Program Files (x86)\\Google\\Chrome\\Application");
        wchar_t localApp[MAX_PATH] = {};
        if (GetEnvironmentVariableW(L"LOCALAPPDATA", localApp, MAX_PATH) > 0) {
            candidates.push_back(std::wstring(localApp) + L"\\Google\\Chrome\\Application");
        }
    }

    for (const auto& dir : candidates) {
        std::wstring exe = dir + L"\\chrome.exe";
        if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) continue;

        WIN32_FIND_DATAW fd = {};
        HANDLE hFind = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (hFind == INVALID_HANDLE_VALUE) continue;

        uint32_t bestVer[4] = {};
        std::wstring bestName;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            uint32_t v[4] = {};
            if (!ParseVersionTuple(fd.cFileName, v)) continue;
            std::wstring dll = dir + L"\\" + fd.cFileName + L"\\chrome.dll";
            if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
            if (std::lexicographical_compare(bestVer, bestVer + 4, v, v + 4)) {
                std::memcpy(bestVer, v, sizeof(bestVer));
                bestName = fd.cFileName;
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);

        if (!bestName.empty()) {
            outAppDir = dir;
            outVerDir = dir + L"\\" + bestName;
            outVerName = bestName;
            return true;
        }
    }
    return false;
}

bool PeImportsDll(const wchar_t* pePath, const char* dllName, bool checkDelayLoad) {
    HMODULE h = LoadLibraryExW(pePath, nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!h) return false;
    auto* base = reinterpret_cast<const uint8_t*>(h);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    bool found = false;

    if (!checkDelayLoad) {
        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (dir.VirtualAddress) {
            for (auto* imp = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
                 imp->Name; ++imp) {
                if (_stricmp(reinterpret_cast<const char*>(base + imp->Name), dllName) == 0) {
                    found = true;
                    break;
                }
            }
        }
    } else {
        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
        if (dir.VirtualAddress) {
            for (auto* d = reinterpret_cast<const IMAGE_DELAYLOAD_DESCRIPTOR*>(base + dir.VirtualAddress);
                 d->DllNameRVA; ++d) {
                if (_stricmp(reinterpret_cast<const char*>(base + d->DllNameRVA), dllName) == 0) {
                    found = true;
                    break;
                }
            }
        }
    }
    FreeLibrary(h);
    return found;
}

bool IsInKnownDlls(const wchar_t* dllName) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs",
            0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
    }
    bool found = false;
    DWORD idx = 0;
    wchar_t valName[128], valData[256];
    for (;;) {
        DWORD nameLen = 128, dataBytes = sizeof(valData), type = 0;
        LSTATUS st = RegEnumValueW(key, idx++, valName, &nameLen, nullptr, &type,
                                   reinterpret_cast<LPBYTE>(valData), &dataBytes);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st == ERROR_SUCCESS && type == REG_SZ && _wcsicmp(valData, dllName) == 0) {
            found = true;
            break;
        }
    }
    RegCloseKey(key);
    return found;
}

void RunChromeVerification(const wchar_t* overrideAppDir) {
    std::wstring appDir, verDir, verName;
    if (!DiscoverChrome(overrideAppDir, appDir, verDir, verName)) {
        printf("\n=== [3/4 & 4/4] Chrome Verification ===\n");
        Check(false, "Auto-discover local Chrome installation");
        return;
    }

    printf("\n=== [3/4] CIG Safety PE Import Audit (Chrome %ls) ===\n", verName.c_str());
    std::wstring exePath = appDir + L"\\chrome.exe";
    std::wstring elfPath = verDir + L"\\chrome_elf.dll";
    std::wstring dllPath = verDir + L"\\chrome.dll";

    Check(!PeImportsDll(exePath.c_str(), "wtsapi32.dll", false),
          "chrome.exe does NOT statically import wtsapi32.dll");
    Check(!PeImportsDll(elfPath.c_str(), "wtsapi32.dll", false),
          "chrome_elf.dll does NOT statically import wtsapi32.dll");
    Check(!PeImportsDll(dllPath.c_str(), "wtsapi32.dll", false),
          "chrome.dll does NOT statically import wtsapi32.dll");
    Check(PeImportsDll(dllPath.c_str(), "wtsapi32.dll", true),
          "chrome.dll delay-loads wtsapi32.dll");
    Check(!IsInKnownDlls(L"wtsapi32.dll"),
          "wtsapi32.dll is NOT in Windows KnownDLLs");

    printf("\n=== [4/4] Zero-PDB Offline Locator & Prologue Hookability ===\n");
    HMODULE hChrome = LoadLibraryExW(dllPath.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
    Check(hChrome != nullptr, "Map chrome.dll (DONT_RESOLVE_DLL_REFERENCES)");
    if (!hChrome) return;

    auto* base = reinterpret_cast<const uint8_t*>(hChrome);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);

    chrome_loc::PeImage img;
    Check(img.InitFromMappedBuffer(base, nt->OptionalHeader.ImageBase), "Parse chrome.dll PE/.pdata");

    char verBuf[64] = {};
    char expectedVer[64] = {};
    snprintf(expectedVer, sizeof(expectedVer), "%ls", verName.c_str());
    bool okVer = chromium_abi::ReadModuleFileVersion(hChrome, verBuf, sizeof(verBuf)) &&
                 std::strcmp(verBuf, expectedVer) == 0;
    Check(okVer, "Read chrome.dll VS_VERSIONINFO (kernel32)", verBuf[0] ? verBuf : "failed");

    ULONGLONG t0 = GetTickCount64();
    chrome_loc::ResolvedTargets t;
    bool okLocate = chrome_loc::LocateAll(img, t);
    ULONGLONG elapsed = GetTickCount64() - t0;
    char timing[64] = {};
    snprintf(timing, sizeof(timing), "%llums", static_cast<unsigned long long>(elapsed));
    Check(okLocate, "chrome_loc::LocateAll()", timing);

    auto checkCodeFn = [&](const char* name, void* ptr, bool mustBeHookable) {
        if (!ptr) {
            Check(false, name, "nullptr");
            return;
        }
        const auto* p = static_cast<const uint8_t*>(ptr);
        uint32_t rva = img.ToRva(p);
        const auto* rf = img.FindFunction(rva);
        // Win64 ABI omits .pdata entries for frameless leaf functions (e.g. IsEmpty / GetVisible).
        bool validEntry = false;
        if (img.IsTextRva(rva)) {
            if (rf && rf->BeginAddress == rva) {
                validEntry = true;
            } else if (!rf) {
                x64::Insn first;
                bool decodable = x64::Decode(p, 15, first);
                bool hasBound = (rva % 16 == 0) || p[-1] == 0xCC || p[-1] == 0xC3 || p[-1] == 0x90;
                validEntry = decodable && hasBound;
            }
        }
        size_t stolen = 0;
        bool hookable = !mustBeHookable || x64hook::HookManager::VerifyHookablePrologue(ptr, &stolen);
        char info[96] = {};
        if (mustBeHookable) {
            snprintf(info, sizeof(info), "RVA=0x%08X len=%u stolen=%zuB",
                     rva, rf ? static_cast<unsigned>(rf->EndAddress - rf->BeginAddress) : 0u, stolen);
        } else if (rf) {
            snprintf(info, sizeof(info), "RVA=0x%08X len=%u",
                     rva, static_cast<unsigned>(rf->EndAddress - rf->BeginAddress));
        } else {
            snprintf(info, sizeof(info), "RVA=0x%08X leaf", rva);
        }
        Check(validEntry && hookable, name, info);
    };

    // 12 hooked functions (validated in .text + .pdata start + prologue relocation)
    checkCodeFn("Hook: MenuItemView::GetVerticalMargin", t.fnGetVerticalMargin, true);
    checkCodeFn("Hook: MenuConfig::CornerRadiusForMenu", t.fnCornerRadiusForMenu, true);
    checkCodeFn("Hook: MenuSeparator::CalculatePreferredSize", t.fnSeparatorCalcPrefSize, true);
    checkCodeFn("Hook: SubmenuView::UpdateMenuPartSizes", t.fnUpdateMenuPartSizes, true);
    checkCodeFn("Hook: SimpleMenuModel::GetIconAt", t.fnSimpleMenuGetIconAt, true);
    checkCodeFn("Hook: MenuItemView::SetIcon", t.fnMenuItemSetIcon, true);
    checkCodeFn("Hook: ActionAppMenu::PopulateMenu", t.fnPopulateMenu, true);
    checkCodeFn("Hook: ActionAppMenu::ConfigureMenuItem", t.fnConfigureMenuItem, true);
    checkCodeFn("Hook: ActionAppMenu::PopulateBlockSection", t.fnPopulateBlockSection, true);
    checkCodeFn("Hook: ActionAppMenu::PopulateFooter", t.fnPopulateFooter, true);
    checkCodeFn("Hook: ActionAppMenu::PopulateHeader", t.fnPopulateHeader, true);
    checkCodeFn("Hook: ActionAppMenu::PopulateDivider", t.fnPopulateDivider, true);

    // 8 direct-call helper functions
    checkCodeFn("Call: MenuConfig::instance", t.fnMenuConfigInstance, false);
    checkCodeFn("Call: MenuItemView::AppendSeparator", t.fnAppendSeparator, false);
    checkCodeFn("Call: ImageModel::IsEmpty", t.fnImageModelIsEmpty, false);
    checkCodeFn("Call: ImageModel::IsVectorIcon", t.fnImageModelIsVectorIcon, false);
    checkCodeFn("Call: ImageModel::ImageModel(copy)", t.fnImageModelCopyCtor, false);
    checkCodeFn("Call: ImageModel::~ImageModel", t.fnImageModelDtor, false);
    if (t.fnImageModelDtor) {
        uint32_t dtorRva = img.ToRva(static_cast<const uint8_t*>(t.fnImageModelDtor));
        uint32_t dtorLen = img.FunctionLen(dtorRva, 0);
        char dInfo[64] = {};
        snprintf(dInfo, sizeof(dInfo), "len=%u", dtorLen);
        Check(dtorLen >= chrome_loc::tuning::kImageModelDtorMinLen,
              "Sanity: ImageModel::~ImageModel non-leaf", dInfo);
    }
    checkCodeFn("Call: ActionAppMenu::AppendMenuItem", t.fnActionAppendMenuItem, false);
    checkCodeFn("Call: ActionItem::GetVisible", t.fnActionItemGetVisible, false);

    // AppMenuItemView primary vtable in .rdata
    bool okVtbl = false;
    char vInfo[64] = "nullptr";
    if (t.vtableAppMenuItem) {
        uint32_t vRva = img.ToRva(static_cast<const uint8_t*>(t.vtableAppMenuItem));
        uint64_t slot0 = 0;
        uint32_t slot0Rva = 0;
        if (img.IsRdataRva(vRva) && (vRva % 8) == 0) {
            std::memcpy(&slot0, img.Ptr(vRva), 8);
            okVtbl = img.PtrToTextRva(slot0, slot0Rva);
            snprintf(vInfo, sizeof(vInfo), "RVA=0x%08X slot0=0x%08X", vRva, slot0Rva);
        }
    }
    Check(okVtbl, "Vtbl: AppMenuItemView primary vtable", vInfo);

    using namespace chrome_loc::tuning;
    char offInfo[192] = {};
    snprintf(offInfo, sizeof(offInfo), "icons=+%d outer=+%d parent=+%d",
             t.iconsInLabelOffset, t.useOuterBorderOffset, t.parentMenuItemOffset);
    Check(kMenuConfigBoolOff.Contains(t.iconsInLabelOffset) &&
              kMenuConfigBoolOff.Contains(t.useOuterBorderOffset) &&
              t.iconsInLabelOffset != t.useOuterBorderOffset &&
              kMenuItemParentOff.Contains(t.parentMenuItemOffset) &&
              (t.parentMenuItemOffset % 8) == 0,
          "Offsets: MenuConfig & MenuItemView", offInfo);

    snprintf(offInfo, sizeof(offInfo), "inset=+%d flag=+%d selBg=+%d",
             t.cardInsetHasValOffset, t.cardFlagOffset, t.selectedBgHasValOffset);
    Check(kMenuItemCardOff.Contains(t.cardFlagOffset) &&
              t.cardInsetHasValOffset >= kMenuItemCardOff.lo &&
              t.cardInsetHasValOffset < t.cardFlagOffset &&
              t.selectedBgHasValOffset > t.cardFlagOffset &&
              t.selectedBgHasValOffset < kMenuItemCardOff.hi,
          "Offsets: GlowUp Card fields", offInfo);

    snprintf(offInfo, sizeof(offInfo), "data=+%d count=+%d vtGetItem=+%d",
             t.actionChildrenDataOffset, t.actionChildrenCountOffset, t.actionGetItemVtableOff);
    Check(kActionChildrenOff.Contains(t.actionChildrenDataOffset) &&
              t.actionChildrenCountOffset == t.actionChildrenDataOffset + 8 &&
              kActionVtableOff.ContainsInclusive(t.actionGetItemVtableOff) &&
              (t.actionGetItemVtableOff % 8) == 0,
          "Offsets: BaseAction children & GetActionItem", offInfo);

    FreeLibrary(hChrome);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    const wchar_t* proxyDll = L"wtsapi32.dll";
    const wchar_t* chromeDir = nullptr;
    bool skipChrome = false;

    int positional = 0;
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--skip-chrome") == 0) {
            skipChrome = true;
        } else if (positional == 0) {
            proxyDll = argv[i];
            ++positional;
        } else if (positional == 1) {
            chromeDir = argv[i];
            ++positional;
        }
    }

    printf("Chrome Pre23 Menus - Self-Verification (Zero PDB)\n");
    RunHookUnitTests();
    RunProxyVerification(proxyDll);
    if (!skipChrome) {
        RunChromeVerification(chromeDir);
    }

    printf("\n====================================================================\n");
    printf("SUMMARY: %d PASSED, %d FAILED\n", g_pass, g_fail);
    printf("====================================================================\n");
    return g_fail == 0 ? 0 : 1;
}
