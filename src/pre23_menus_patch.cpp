// Chrome Pre23 Menus core patch (zero-PDB browser-process DLL).

#include <windows.h>

#include <algorithm>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cwchar>

#include "chrome_locator.hpp"
#include "chromium_abi.hpp"
#include "version.h"
#include "x64_hook.hpp"

namespace {

using namespace chromium_abi;

enum class TopButtonsMode : int {
    kRestore = 0,
    kRemove = 1,
    kOriginal = 2,
};

struct ModConfig {
    int itemVerticalMargin = 4;
    int menuCornerRadius = 0;
    bool showOuterBorder = true;
    int separatorMaxHeight = 3;
    bool stripDecorativeIcons = true;
    bool alignIconlessItemsLeft = true;
    bool simplifyGlowUpMenu = true;
    TopButtonsMode topButtonsMode = TopButtonsMode::kRestore;
    bool restoreFooterRows = true;
    bool enableLog = false;
};

ModConfig g_cfg;
chrome_loc::ResolvedTargets g_res;
wchar_t g_logPath[MAX_PATH] = {};

alignas(16) unsigned char g_emptyImageModel[kEmptyImageModelStorageSize] = {};
bool g_emptyImageModelValid = false;

MenuConfigCornerRadiusFn g_origCornerRadiusForMenu = nullptr;
MenuSeparatorCalcSizeFn g_origSeparatorCalcSize = nullptr;
MenuItemGetVerticalMarginFn g_origGetVerticalMargin = nullptr;
SubmenuUpdatePartSizesFn g_origUpdateMenuPartSizes = nullptr;
SimpleMenuGetIconAtFn g_origSimpleMenuGetIconAt = nullptr;
MenuItemSetIconFn g_origMenuItemSetIcon = nullptr;
ActionAppMenuPopulateMenuFn g_origPopulateMenu = nullptr;
ActionAppMenuConfigureItemFn g_origConfigureMenuItem = nullptr;
ActionAppMenuPopulateSectionFn g_origPopulateBlockSection = nullptr;
ActionAppMenuPopulateSectionFn g_origPopulateFooter = nullptr;
ActionAppMenuPopulateSectionFn g_origPopulateHeader = nullptr;
ActionAppMenuPopulateDividerFn g_origPopulateDivider = nullptr;

thread_local bool g_rootHasItems = false;

template <typename Fn>
Fn AsFn(void* ptr) {
    return reinterpret_cast<Fn>(ptr);
}

void WriteLog(const char* fmt, ...) {
    if (!g_cfg.enableLog || g_logPath[0] == L'\0') return;
    FILE* fp = _wfopen(g_logPath, L"a");
    if (!fp) {
        // Unprivileged chrome.exe cannot write into Program Files; fall back to %TEMP%.
        wchar_t tmp[MAX_PATH] = {};
        if (GetTempPathW(MAX_PATH, tmp) > 0) {
            std::swprintf(g_logPath, MAX_PATH, L"%ls%ls", tmp, mod_meta::kLogFileName);
            fp = _wfopen(g_logPath, L"a");
        }
    }
    if (!fp) return;

    SYSTEMTIME st = {};
    GetLocalTime(&st);
    fprintf(fp, "[%04u-%02u-%02u %02u:%02u:%02u.%03u PID=%lu] ",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
            st.wMilliseconds, static_cast<unsigned long>(GetCurrentProcessId()));
    va_list ap;
    va_start(ap, fmt);
    vfprintf(fp, fmt, ap);
    va_end(ap);
    fputc('\n', fp);
    fclose(fp);
}

void LoadIniSettings(HMODULE selfMod) {
    wchar_t dir[MAX_PATH] = {};
    if (GetModuleFileNameW(selfMod, dir, MAX_PATH) == 0) return;
    if (wchar_t* slash = wcsrchr(dir, L'\\')) {
        *(slash + 1) = L'\0';
    }
    std::swprintf(g_logPath, MAX_PATH, L"%ls%ls", dir, mod_meta::kLogFileName);

    wchar_t iniPath[MAX_PATH] = {};
    std::swprintf(iniPath, MAX_PATH, L"%ls%ls", dir, mod_meta::kIniFileName);
    if (GetFileAttributesW(iniPath) == INVALID_FILE_ATTRIBUTES) return;

    const PCWSTR sec = mod_meta::kIniSection;
    auto readInt = [&](PCWSTR key, int fallback, int lo, int hi) {
        return std::clamp<int>(GetPrivateProfileIntW(sec, key, fallback, iniPath), lo, hi);
    };
    auto readBool = [&](PCWSTR key, bool fallback) {
        return GetPrivateProfileIntW(sec, key, fallback ? 1 : 0, iniPath) != 0;
    };

    g_cfg.itemVerticalMargin = readInt(L"itemVerticalMargin", g_cfg.itemVerticalMargin, -1, 12);
    g_cfg.menuCornerRadius = readInt(L"menuCornerRadius", g_cfg.menuCornerRadius, -1, 16);
    g_cfg.showOuterBorder = readBool(L"showOuterBorder", g_cfg.showOuterBorder);
    g_cfg.separatorMaxHeight = readInt(L"separatorMaxHeight", g_cfg.separatorMaxHeight, -1, 20);
    g_cfg.stripDecorativeIcons = readBool(L"stripDecorativeIcons", g_cfg.stripDecorativeIcons);
    g_cfg.alignIconlessItemsLeft = readBool(L"alignIconlessItemsLeft", g_cfg.alignIconlessItemsLeft);
    g_cfg.simplifyGlowUpMenu = readBool(L"simplifyGlowUpMenu", g_cfg.simplifyGlowUpMenu);
    g_cfg.enableLog = readBool(L"enableLog", g_cfg.enableLog);

    wchar_t buf[32] = {};
    GetPrivateProfileStringW(sec, L"glowUpTopButtons", L"restore", buf, 32, iniPath);
    if (_wcsicmp(buf, L"remove") == 0) g_cfg.topButtonsMode = TopButtonsMode::kRemove;
    else if (_wcsicmp(buf, L"original") == 0) g_cfg.topButtonsMode = TopButtonsMode::kOriginal;
    else g_cfg.topButtonsMode = TopButtonsMode::kRestore;

    GetPrivateProfileStringW(sec, L"glowUpFooterBar", L"restore", buf, 32, iniPath);
    g_cfg.restoreFooterRows = (_wcsicmp(buf, L"original") != 0);
}

bool IsRootMenuItem(const void* item) {
    if (!item || g_res.parentMenuItemOffset < 0) return false;
    const void* parent = *reinterpret_cast<const void* const*>(
        static_cast<const uint8_t*>(item) + g_res.parentMenuItemOffset);
    return parent == nullptr;
}

void ApplyMenuConfigFlags(void* cfgPtr) {
    if (!cfgPtr) return;
    auto* cfg = static_cast<uint8_t*>(cfgPtr);
    if (g_cfg.alignIconlessItemsLeft && g_res.iconsInLabelOffset >= 0 &&
        cfg[g_res.iconsInLabelOffset] <= 1) {
        cfg[g_res.iconsInLabelOffset] = 1;
    }
    if (g_cfg.showOuterBorder && g_cfg.menuCornerRadius == 0 &&
        g_res.useOuterBorderOffset >= 0 && cfg[g_res.useOuterBorderOffset] <= 1) {
        cfg[g_res.useOuterBorderOffset] = 1;
    }
}

int OnGetVerticalMargin(const void* self) {
    int orig = g_origGetVerticalMargin(self);
    return g_cfg.itemVerticalMargin < 0 ? orig : std::min(orig, g_cfg.itemVerticalMargin);
}

int OnCornerRadiusForMenu(const void* self, const void* controller) {
    ApplyMenuConfigFlags(const_cast<void*>(self));
    int orig = g_origCornerRadiusForMenu(self, controller);
    return (g_cfg.menuCornerRadius < 0 || orig == 0) ? orig : g_cfg.menuCornerRadius;
}

GfxSize* OnSeparatorCalcSize(
    const void* self, GfxSize* result, const void* availableSize) {
    GfxSize* out = g_origSeparatorCalcSize(self, result, availableSize);
    if (result && g_cfg.separatorMaxHeight > 0 && result->height > g_cfg.separatorMaxHeight) {
        result->height = g_cfg.separatorMaxHeight;
    }
    return out;
}

void OnUpdateMenuPartSizes(void* self) {
    if (auto fn = AsFn<MenuConfigInstanceFn>(g_res.fnMenuConfigInstance)) {
        ApplyMenuConfigFlags(fn());
    }
    g_origUpdateMenuPartSizes(self);
}

void* OnSimpleMenuGetIconAt(const void* self, void* sretResult, size_t index) {
    void* out = g_origSimpleMenuGetIconAt(self, sretResult, index);
    auto fnIsVec = AsFn<ImageModelBoolFn>(g_res.fnImageModelIsVectorIcon);
    if (sretResult && g_cfg.stripDecorativeIcons && g_emptyImageModelValid &&
        fnIsVec && fnIsVec(sretResult)) {
        AsFn<ImageModelDtorFn>(g_res.fnImageModelDtor)(sretResult);
        AsFn<ImageModelCopyCtorFn>(g_res.fnImageModelCopyCtor)(sretResult, g_emptyImageModel);
    }
    return out;
}

void OnConfigureMenuItem(
    void* self, void* item, void* action,
    int topRadius, int bottomRadius, bool addTopPadding, bool addBottomPadding);

size_t GetActionChildCount(const void* baseAction) {
    if (!baseAction || g_res.actionChildrenCountOffset < 0) return 0;
    return *reinterpret_cast<const size_t*>(
        static_cast<const uint8_t*>(baseAction) + g_res.actionChildrenCountOffset);
}

bool IsActionVisible(void* baseAction) {
    if (!baseAction) return false;
    auto fnVisible = AsFn<ActionItemGetVisibleFn>(g_res.fnActionItemGetVisible);
    if (!fnVisible || g_res.actionGetItemVtableOff < 0) return true;
    using GetActionItemFn = void* (*)(void*);
    const auto* vtbl = *reinterpret_cast<const uint8_t* const*>(baseAction);
    auto getActionItem =
        *reinterpret_cast<const GetActionItemFn*>(vtbl + g_res.actionGetItemVtableOff);
    void* actionItem = getActionItem ? getActionItem(baseAction) : nullptr;
    return actionItem && fnVisible(actionItem);
}

bool AppendActionChildrenAsRows(
    void* self, void* parent, void* containerAction,
    bool swapLeadingLeafAndSubmenu, bool insertLeadingSeparator) {
    auto fnAppendItem = AsFn<ActionAppMenuAppendItemFn>(g_res.fnActionAppendMenuItem);
    if (!self || !parent || !containerAction || !fnAppendItem || !g_origConfigureMenuItem ||
        g_res.actionChildrenDataOffset < 0 || g_res.actionChildrenCountOffset < 0) {
        return false;
    }

    const size_t count = GetActionChildCount(containerAction);
    auto* const* data = *reinterpret_cast<void* const* const*>(
        static_cast<const uint8_t*>(containerAction) + g_res.actionChildrenDataOffset);
    if (!data || count == 0 || count > kMaxActionChildren) return false;

    size_t order[kMaxActionChildren];
    for (size_t i = 0; i < count; ++i) order[i] = i;
    // Glow Up footer order is [Settings (leaf), Help (submenu), Exit]; classic order puts Help first.
    if (swapLeadingLeafAndSubmenu && count >= 2 &&
        GetActionChildCount(data[0]) == 0 && GetActionChildCount(data[1]) > 0) {
        std::swap(order[0], order[1]);
    }

    auto fnAppendSep = AsFn<MenuItemAppendSeparatorFn>(g_res.fnAppendSeparator);
    const OptionalSizeT noIndex = {};
    bool addedAny = false;
    for (size_t k = 0; k < count; ++k) {
        void* child = data[order[k]];
        if (!IsActionVisible(child)) continue;

        if (!addedAny && insertLeadingSeparator && fnAppendSep) {
            fnAppendSep(parent, 0);
        }

        void* item = fnAppendItem(self, child, parent, &noIndex);
        if (!item) continue;

        OnConfigureMenuItem(self, item, child, 0, 0, false, false);
        addedAny = true;

        if (GetActionChildCount(child) > 0 && g_origPopulateMenu) {
            g_origPopulateMenu(self, item, child, 0);
        }
    }
    return addedAny;
}

void OnPopulateMenu(void* self, void* parent, void* action, size_t startIndex) {
    if (startIndex == 0 && IsRootMenuItem(parent)) {
        g_rootHasItems = false;
    }
    g_origPopulateMenu(self, parent, action, startIndex);
}

void OnMenuItemSetIcon(void* self, const void* imageModel) {
    auto fnIsVec = AsFn<ImageModelBoolFn>(g_res.fnImageModelIsVectorIcon);
    if (self && imageModel && g_cfg.stripDecorativeIcons && g_emptyImageModelValid &&
        fnIsVec && g_res.vtableAppMenuItem &&
        *reinterpret_cast<const void* const*>(self) == g_res.vtableAppMenuItem &&
        fnIsVec(imageModel)) {
        g_origMenuItemSetIcon(self, g_emptyImageModel);
        return;
    }
    g_origMenuItemSetIcon(self, imageModel);
}

void OnPopulateBlockSection(void* self, void* parent, void* action) {
    if (g_cfg.topButtonsMode == TopButtonsMode::kRemove) return;
    if (g_cfg.topButtonsMode == TopButtonsMode::kRestore &&
        AppendActionChildrenAsRows(self, parent, action, false, false)) {
        if (IsRootMenuItem(parent)) g_rootHasItems = true;
        return;
    }
    g_origPopulateBlockSection(self, parent, action);
    if (IsRootMenuItem(parent)) g_rootHasItems = true;
}

void OnPopulateFooter(void* self, void* parent, void* action) {
    if (g_cfg.restoreFooterRows && IsRootMenuItem(parent) &&
        AppendActionChildrenAsRows(self, parent, action, true, g_rootHasItems)) {
        g_rootHasItems = true;
        return;
    }
    g_origPopulateFooter(self, parent, action);
}

void OnPopulateHeader(void* self, void* parent, void* action) {
    if (g_cfg.simplifyGlowUpMenu && IsRootMenuItem(parent)) {
        if (g_rootHasItems) {
            if (auto fnAppendSep = AsFn<MenuItemAppendSeparatorFn>(g_res.fnAppendSeparator)) {
                fnAppendSep(parent, 0);
            }
        }
        return;
    }
    g_origPopulateHeader(self, parent, action);
    if (IsRootMenuItem(parent)) g_rootHasItems = true;
}

void OnPopulateDivider(void* parent, void* action) {
    if (g_cfg.simplifyGlowUpMenu && IsRootMenuItem(parent)) {
        if (auto fnAppendSep = AsFn<MenuItemAppendSeparatorFn>(g_res.fnAppendSeparator)) {
            fnAppendSep(parent, 0);
            return;
        }
    }
    g_origPopulateDivider(parent, action);
}

void OnConfigureMenuItem(
    void* self, void* item, void* action,
    int topRadius, int bottomRadius, bool addTopPadding, bool addBottomPadding) {
    if (!g_cfg.simplifyGlowUpMenu) {
        g_origConfigureMenuItem(
            self, item, action, topRadius, bottomRadius, addTopPadding, addBottomPadding);
        g_rootHasItems = true;
        return;
    }

    g_origConfigureMenuItem(self, item, action, 0, 0, false, false);
    if (item && g_res.cardFlagOffset >= 0) {
        auto* bytes = static_cast<uint8_t*>(item);
        if (bytes[g_res.cardFlagOffset] == 1) {
            bytes[g_res.cardFlagOffset] = 0;
            if (g_res.cardInsetHasValOffset >= 0 && bytes[g_res.cardInsetHasValOffset] == 1) {
                bytes[g_res.cardInsetHasValOffset] = 0;
            }
            if (g_res.selectedBgHasValOffset >= 0 && bytes[g_res.selectedBgHasValOffset] == 1) {
                bytes[g_res.selectedBgHasValOffset] = 0;
            }
            g_rootHasItems = true;
        }
    }
}

DWORD WINAPI PatchWorkerThread(void* param) {
    LoadIniSettings(static_cast<HMODULE>(param));

    // chrome.dll is already mapped when it delay-loads wtsapi32.dll; bounded wait handles edge cases.
    HMODULE chromeMod = nullptr;
    for (int i = 0; i < 500; ++i) {
        chromeMod = GetModuleHandleW(mod_meta::kChromeDllName);
        if (chromeMod) break;
        Sleep(10);
    }
    if (!chromeMod) {
        WriteLog("[EXIT] chrome.dll not found in process");
        return 0;
    }

    char chromeVer[64] = "unknown";
    ReadModuleFileVersion(chromeMod, chromeVer, sizeof(chromeVer));

    ULONGLONG t0 = GetTickCount64();
    chrome_loc::PeImage img;
    if (!img.InitFromLoadedModule(chromeMod)) {
        WriteLog("[ERROR] failed to parse chrome.dll PE headers");
        return 0;
    }

    chrome_loc::LocateAll(img, g_res);
    ULONGLONG elapsed = GetTickCount64() - t0;

    auto fnIsEmpty = AsFn<ImageModelBoolFn>(g_res.fnImageModelIsEmpty);
    auto fnIsVec = AsFn<ImageModelBoolFn>(g_res.fnImageModelIsVectorIcon);
    if (fnIsEmpty && fnIsVec && fnIsEmpty(g_emptyImageModel) && !fnIsVec(g_emptyImageModel)) {
        g_emptyImageModelValid = true;
    }

    // Intentionally process-lifetime: avoid VirtualProtect/unhooking during process teardown.
    auto* hooks = new x64hook::HookManager();
    if (!hooks->InitNear(chromeMod)) {
        WriteLog("[ERROR] failed to allocate near trampoline pool for chrome.dll");
        return 0;
    }

    bool okMargin = hooks->Install(g_res.fnGetVerticalMargin, OnGetVerticalMargin, &g_origGetVerticalMargin);
    bool okRadius = hooks->Install(g_res.fnCornerRadiusForMenu, OnCornerRadiusForMenu, &g_origCornerRadiusForMenu);
    bool okSep = hooks->Install(g_res.fnSeparatorCalcPrefSize, OnSeparatorCalcSize, &g_origSeparatorCalcSize);
    bool okPart = (g_res.iconsInLabelOffset >= 0 || g_res.useOuterBorderOffset >= 0) &&
                  hooks->Install(g_res.fnUpdateMenuPartSizes, OnUpdateMenuPartSizes, &g_origUpdateMenuPartSizes);
    bool okIconAt = g_emptyImageModelValid && g_res.fnImageModelCopyCtor && g_res.fnImageModelDtor &&
                    hooks->Install(g_res.fnSimpleMenuGetIconAt, OnSimpleMenuGetIconAt, &g_origSimpleMenuGetIconAt);
    bool okSetIcon = g_emptyImageModelValid && g_res.vtableAppMenuItem &&
                     hooks->Install(g_res.fnMenuItemSetIcon, OnMenuItemSetIcon, &g_origMenuItemSetIcon);

    bool okPopMenu = hooks->Install(g_res.fnPopulateMenu, OnPopulateMenu, &g_origPopulateMenu);
    bool okCfgItem = hooks->Install(g_res.fnConfigureMenuItem, OnConfigureMenuItem, &g_origConfigureMenuItem);
    bool okBlock = hooks->Install(g_res.fnPopulateBlockSection, OnPopulateBlockSection, &g_origPopulateBlockSection);
    bool okFooter = hooks->Install(g_res.fnPopulateFooter, OnPopulateFooter, &g_origPopulateFooter);
    bool okHeader = hooks->Install(g_res.fnPopulateHeader, OnPopulateHeader, &g_origPopulateHeader);
    bool okDivider = hooks->Install(g_res.fnPopulateDivider, OnPopulateDivider, &g_origPopulateDivider);

    WriteLog("[ACTIVE] mod=v%s chrome=%s | scan=%llums | "
             "Margin=%s Radius=%s Sep=%s Part=%s IconAt=%s SetIcon=%s | "
             "icons_in_label=+%d outer_border=+%d parent=+%d | "
             "GlowUp(Pop=%s Cfg=%s Block=%s Footer=%s Hdr=%s Div=%s "
             "Card=+%d/+%d/+%d Action=+%d/+%d/vt+%d)",
             mod_meta::kVersion, chromeVer,
             static_cast<unsigned long long>(elapsed),
             okMargin ? "OK" : "MISS", okRadius ? "OK" : "MISS", okSep ? "OK" : "MISS",
             okPart ? "OK" : "MISS", okIconAt ? "OK" : "MISS", okSetIcon ? "OK" : "MISS",
             g_res.iconsInLabelOffset, g_res.useOuterBorderOffset, g_res.parentMenuItemOffset,
             okPopMenu ? "OK" : "MISS", okCfgItem ? "OK" : "MISS",
             okBlock ? "OK" : "MISS", okFooter ? "OK" : "MISS", okHeader ? "OK" : "MISS", okDivider ? "OK" : "MISS",
             g_res.cardFlagOffset, g_res.cardInsetHasValOffset, g_res.selectedBgHasValOffset,
             g_res.actionChildrenDataOffset, g_res.actionChildrenCountOffset, g_res.actionGetItemVtableOff);
    return 0;
}

}  // namespace

void StartPre23MenusPatch(HMODULE selfMod) {
    HANDLE hThread = CreateThread(nullptr, 0, PatchWorkerThread, selfMod, 0, nullptr);
    if (hThread) CloseHandle(hThread);
}
