// Chrome Pre23 Menus core patch (zero-PDB browser-process DLL).

#include <windows.h>

#include <algorithm>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cwchar>

#include "chrome_locator.hpp"
#include "x64_hook.hpp"

namespace {

struct GfxSize {
    int width;
    int height;
};
static_assert(sizeof(GfxSize) == 8, "gfx::Size must be 8 bytes");

// Matches libc++ std::optional<size_t> passed by hidden pointer on Win64.
struct OptionalSizeT {
    uint64_t value = 0;
    uint8_t hasValue = 0;
    uint8_t pad[7] = {};
};
static_assert(sizeof(OptionalSizeT) == 16, "std::optional<size_t> must be 16 bytes");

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
    bool enableLog = true;
};

struct RuntimeOffsets {
    const void* vtableAppMenuItem = nullptr;
    int iconsInLabel = -1;
    int useOuterBorder = -1;
    int parentMenuItem = -1;
    int cardFlag = -1;
    int cardInsetHasVal = -1;
    int selectedBgHasVal = -1;
    int actionChildrenData = -1;
    int actionChildrenCount = -1;
    int actionGetItemVtable = -1;
};

ModConfig g_cfg;
RuntimeOffsets g_off;
wchar_t g_logPath[MAX_PATH] = {};

// Zero-initialized empty ui::ImageModel storage; validated at startup via ImageModel::IsEmpty().
alignas(16) unsigned char g_emptyImageModel[128] = {};
bool g_emptyImageModelValid = false;

using MenuConfigInstanceFn = void* (*)();
using MenuConfigCornerRadiusFn = int (*)(const void* self, const void* controller);
using MenuSeparatorCalcSizeFn =
    GfxSize* (*)(const void* self, GfxSize* sretResult, const void* availableSize);
using MenuItemGetVerticalMarginFn = int (*)(const void* self);
using MenuItemSetIconFn = void (*)(void* self, const void* imageModel);
using MenuItemAppendSeparatorFn = void* (*)(void* self, int separatorType);
using SubmenuUpdatePartSizesFn = void (*)(void* self);
using SimpleMenuGetIconAtFn = void* (*)(const void* self, void* sretResult, size_t index);
using ImageModelBoolFn = bool (*)(const void* imageModel);
using ImageModelCopyCtorFn = void (*)(void* dst, const void* src);
using ImageModelDtorFn = void (*)(void* self);
using ActionAppMenuPopulateMenuFn =
    void (*)(void* self, void* parent, void* action, size_t startIndex);
using ActionAppMenuAppendItemFn =
    void* (*)(void* self, void* baseAction, void* parent, const OptionalSizeT* index);
using ActionAppMenuConfigureItemFn = void (*)(
    void* self, void* item, void* action,
    int topRadius, int bottomRadius, bool addTopPadding, bool addBottomPadding);
using ActionAppMenuPopulateSectionFn = void (*)(void* self, void* parent, void* action);
using ActionAppMenuPopulateDividerFn = void (*)(void* parent, void* action);
using ActionItemGetVisibleFn = bool (*)(const void* actionItem);

MenuConfigInstanceFn g_fnMenuConfigInstance = nullptr;
MenuConfigCornerRadiusFn g_origCornerRadiusForMenu = nullptr;
MenuSeparatorCalcSizeFn g_origSeparatorCalcSize = nullptr;
MenuItemGetVerticalMarginFn g_origGetVerticalMargin = nullptr;
SubmenuUpdatePartSizesFn g_origUpdateMenuPartSizes = nullptr;
SimpleMenuGetIconAtFn g_origSimpleMenuGetIconAt = nullptr;
MenuItemSetIconFn g_origMenuItemSetIcon = nullptr;
MenuItemAppendSeparatorFn g_fnAppendSeparator = nullptr;
ImageModelBoolFn g_fnIsVectorIcon = nullptr;
ImageModelCopyCtorFn g_fnImageModelCopyCtor = nullptr;
ImageModelDtorFn g_fnImageModelDtor = nullptr;

ActionAppMenuPopulateMenuFn g_origPopulateMenu = nullptr;
ActionAppMenuAppendItemFn g_fnActionAppendMenuItem = nullptr;
ActionAppMenuConfigureItemFn g_origConfigureMenuItem = nullptr;
ActionAppMenuPopulateSectionFn g_origPopulateBlockSection = nullptr;
ActionAppMenuPopulateSectionFn g_origPopulateFooter = nullptr;
ActionAppMenuPopulateSectionFn g_origPopulateHeader = nullptr;
ActionAppMenuPopulateDividerFn g_origPopulateDivider = nullptr;
ActionItemGetVisibleFn g_fnActionItemGetVisible = nullptr;

thread_local bool g_rootHasItems = false;

void WriteLog(const char* fmt, ...) {
    if (!g_cfg.enableLog || g_logPath[0] == L'\0') return;
    FILE* fp = _wfopen(g_logPath, L"a");
    if (!fp) {
        // Unprivileged chrome.exe cannot write into Program Files; fall back to %TEMP%.
        wchar_t tmp[MAX_PATH] = {};
        if (GetTempPathW(MAX_PATH, tmp) > 0) {
            std::swprintf(g_logPath, MAX_PATH, L"%lschrome_pre23_menus.log", tmp);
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
    std::swprintf(g_logPath, MAX_PATH, L"%lschrome_pre23_menus.log", dir);

    wchar_t iniPath[MAX_PATH] = {};
    std::swprintf(iniPath, MAX_PATH, L"%lschrome_pre23_menus.ini", dir);
    if (GetFileAttributesW(iniPath) == INVALID_FILE_ATTRIBUTES) return;

    constexpr PCWSTR kSec = L"Pre23Menus";
    g_cfg.itemVerticalMargin =
        std::clamp<int>(GetPrivateProfileIntW(kSec, L"itemVerticalMargin", 4, iniPath), -1, 12);
    g_cfg.menuCornerRadius =
        std::clamp<int>(GetPrivateProfileIntW(kSec, L"menuCornerRadius", 0, iniPath), -1, 16);
    g_cfg.showOuterBorder = GetPrivateProfileIntW(kSec, L"showOuterBorder", 1, iniPath) != 0;
    g_cfg.separatorMaxHeight =
        std::clamp<int>(GetPrivateProfileIntW(kSec, L"separatorMaxHeight", 3, iniPath), -1, 20);
    g_cfg.stripDecorativeIcons =
        GetPrivateProfileIntW(kSec, L"stripDecorativeIcons", 1, iniPath) != 0;
    g_cfg.alignIconlessItemsLeft =
        GetPrivateProfileIntW(kSec, L"alignIconlessItemsLeft", 1, iniPath) != 0;
    g_cfg.simplifyGlowUpMenu =
        GetPrivateProfileIntW(kSec, L"simplifyGlowUpMenu", 1, iniPath) != 0;
    g_cfg.enableLog = GetPrivateProfileIntW(kSec, L"enableLog", 1, iniPath) != 0;

    wchar_t buf[32] = {};
    GetPrivateProfileStringW(kSec, L"glowUpTopButtons", L"restore", buf, 32, iniPath);
    if (_wcsicmp(buf, L"remove") == 0) g_cfg.topButtonsMode = TopButtonsMode::kRemove;
    else if (_wcsicmp(buf, L"original") == 0) g_cfg.topButtonsMode = TopButtonsMode::kOriginal;
    else g_cfg.topButtonsMode = TopButtonsMode::kRestore;

    GetPrivateProfileStringW(kSec, L"glowUpFooterBar", L"restore", buf, 32, iniPath);
    g_cfg.restoreFooterRows = (_wcsicmp(buf, L"original") != 0);
}

bool IsRootMenuItem(const void* item) {
    if (!item || g_off.parentMenuItem < 0) return false;
    const void* parent = *reinterpret_cast<const void* const*>(
        static_cast<const uint8_t*>(item) + g_off.parentMenuItem);
    return parent == nullptr;
}

void ApplyMenuConfigFlags(void* cfgPtr) {
    if (!cfgPtr) return;
    auto* cfg = static_cast<uint8_t*>(cfgPtr);
    if (g_cfg.alignIconlessItemsLeft && g_off.iconsInLabel >= 0 &&
        cfg[g_off.iconsInLabel] <= 1) {
        cfg[g_off.iconsInLabel] = 1;
    }
    if (g_cfg.showOuterBorder && g_cfg.menuCornerRadius == 0 &&
        g_off.useOuterBorder >= 0 && cfg[g_off.useOuterBorder] <= 1) {
        cfg[g_off.useOuterBorder] = 1;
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
    if (g_fnMenuConfigInstance) ApplyMenuConfigFlags(g_fnMenuConfigInstance());
    g_origUpdateMenuPartSizes(self);
}

void* OnSimpleMenuGetIconAt(const void* self, void* sretResult, size_t index) {
    void* out = g_origSimpleMenuGetIconAt(self, sretResult, index);
    if (sretResult && g_cfg.stripDecorativeIcons && g_emptyImageModelValid &&
        g_fnIsVectorIcon && g_fnIsVectorIcon(sretResult)) {
        g_fnImageModelDtor(sretResult);
        g_fnImageModelCopyCtor(sretResult, g_emptyImageModel);
    }
    return out;
}

void OnConfigureMenuItem(
    void* self, void* item, void* action,
    int topRadius, int bottomRadius, bool addTopPadding, bool addBottomPadding);

size_t GetActionChildCount(const void* baseAction) {
    if (!baseAction || g_off.actionChildrenCount < 0) return 0;
    return *reinterpret_cast<const size_t*>(
        static_cast<const uint8_t*>(baseAction) + g_off.actionChildrenCount);
}

bool IsActionVisible(void* baseAction) {
    if (!baseAction) return false;
    if (!g_fnActionItemGetVisible || g_off.actionGetItemVtable < 0) return true;
    using GetActionItemFn = void* (*)(void*);
    const auto* vtbl = *reinterpret_cast<const uint8_t* const*>(baseAction);
    auto getActionItem =
        *reinterpret_cast<const GetActionItemFn*>(vtbl + g_off.actionGetItemVtable);
    void* actionItem = getActionItem ? getActionItem(baseAction) : nullptr;
    return actionItem && g_fnActionItemGetVisible(actionItem);
}

bool AppendActionChildrenAsRows(
    void* self, void* parent, void* containerAction,
    bool swapLeadingLeafAndSubmenu, bool insertLeadingSeparator) {
    if (!self || !parent || !containerAction ||
        !g_fnActionAppendMenuItem || !g_origConfigureMenuItem ||
        g_off.actionChildrenData < 0 || g_off.actionChildrenCount < 0) {
        return false;
    }

    const size_t count = GetActionChildCount(containerAction);
    auto* const* data = *reinterpret_cast<void* const* const*>(
        static_cast<const uint8_t*>(containerAction) + g_off.actionChildrenData);
    if (!data || count == 0 || count > 32) return false;

    size_t order[32];
    for (size_t i = 0; i < count; ++i) order[i] = i;
    // Glow Up footer order is [Settings (leaf), Help (submenu), Exit]; classic order puts Help first.
    if (swapLeadingLeafAndSubmenu && count >= 2 &&
        GetActionChildCount(data[0]) == 0 && GetActionChildCount(data[1]) > 0) {
        std::swap(order[0], order[1]);
    }

    const OptionalSizeT noIndex = {};
    bool addedAny = false;
    for (size_t k = 0; k < count; ++k) {
        void* child = data[order[k]];
        if (!IsActionVisible(child)) continue;

        if (!addedAny && insertLeadingSeparator && g_fnAppendSeparator) {
            g_fnAppendSeparator(parent, 0);
        }

        void* item = g_fnActionAppendMenuItem(self, child, parent, &noIndex);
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
    if (self && imageModel && g_cfg.stripDecorativeIcons && g_emptyImageModelValid &&
        g_fnIsVectorIcon && g_off.vtableAppMenuItem &&
        *reinterpret_cast<const void* const*>(self) == g_off.vtableAppMenuItem &&
        g_fnIsVectorIcon(imageModel)) {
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
        if (g_rootHasItems && g_fnAppendSeparator) {
            g_fnAppendSeparator(parent, 0);
        }
        return;
    }
    g_origPopulateHeader(self, parent, action);
    if (IsRootMenuItem(parent)) g_rootHasItems = true;
}

void OnPopulateDivider(void* parent, void* action) {
    if (g_cfg.simplifyGlowUpMenu && g_fnAppendSeparator && IsRootMenuItem(parent)) {
        g_fnAppendSeparator(parent, 0);
        return;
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
    if (item && g_off.cardFlag >= 0) {
        auto* bytes = static_cast<uint8_t*>(item);
        if (bytes[g_off.cardFlag] == 1) {
            bytes[g_off.cardFlag] = 0;
            if (g_off.cardInsetHasVal >= 0 && bytes[g_off.cardInsetHasVal] == 1) {
                bytes[g_off.cardInsetHasVal] = 0;
            }
            if (g_off.selectedBgHasVal >= 0 && bytes[g_off.selectedBgHasVal] == 1) {
                bytes[g_off.selectedBgHasVal] = 0;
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
        chromeMod = GetModuleHandleW(L"chrome.dll");
        if (chromeMod) break;
        Sleep(10);
    }
    if (!chromeMod) {
        WriteLog("[EXIT] chrome.dll not found in process");
        return 0;
    }

    ULONGLONG t0 = GetTickCount64();
    chrome_loc::PeImage img;
    if (!img.InitFromLoadedModule(chromeMod)) {
        WriteLog("[ERROR] failed to parse chrome.dll PE headers");
        return 0;
    }

    chrome_loc::ResolvedTargets resolved;
    chrome_loc::LocateAll(img, resolved);
    ULONGLONG elapsed = GetTickCount64() - t0;

    g_off.vtableAppMenuItem = resolved.vtableAppMenuItem;
    g_off.iconsInLabel = resolved.iconsInLabelOffset;
    g_off.useOuterBorder = resolved.useOuterBorderOffset;
    g_off.parentMenuItem = resolved.parentMenuItemOffset;
    g_off.cardFlag = resolved.cardFlagOffset;
    g_off.cardInsetHasVal = resolved.cardInsetHasValOffset;
    g_off.selectedBgHasVal = resolved.selectedBgHasValOffset;
    g_off.actionChildrenData = resolved.actionChildrenDataOffset;
    g_off.actionChildrenCount = resolved.actionChildrenCountOffset;
    g_off.actionGetItemVtable = resolved.actionGetItemVtableOff;

    g_fnMenuConfigInstance = reinterpret_cast<MenuConfigInstanceFn>(resolved.fnMenuConfigInstance);
    g_fnAppendSeparator = reinterpret_cast<MenuItemAppendSeparatorFn>(resolved.fnAppendSeparator);
    g_fnActionAppendMenuItem = reinterpret_cast<ActionAppMenuAppendItemFn>(resolved.fnActionAppendMenuItem);
    g_fnActionItemGetVisible = reinterpret_cast<ActionItemGetVisibleFn>(resolved.fnActionItemGetVisible);
    g_fnIsVectorIcon = reinterpret_cast<ImageModelBoolFn>(resolved.fnImageModelIsVectorIcon);
    g_fnImageModelCopyCtor = reinterpret_cast<ImageModelCopyCtorFn>(resolved.fnImageModelCopyCtor);
    g_fnImageModelDtor = reinterpret_cast<ImageModelDtorFn>(resolved.fnImageModelDtor);

    auto fnIsEmpty = reinterpret_cast<ImageModelBoolFn>(resolved.fnImageModelIsEmpty);
    if (fnIsEmpty && g_fnImageModelCopyCtor && g_fnImageModelDtor &&
        fnIsEmpty(g_emptyImageModel) &&
        (!g_fnIsVectorIcon || !g_fnIsVectorIcon(g_emptyImageModel))) {
        g_emptyImageModelValid = true;
    }

    // Intentionally process-lifetime: avoid VirtualProtect/unhooking during process teardown.
    auto* hooks = new x64hook::HookManager();
    if (!hooks->InitNear(chromeMod)) {
        WriteLog("[ERROR] failed to allocate near trampoline pool for chrome.dll");
        return 0;
    }

    bool okMargin = hooks->Install(resolved.fnGetVerticalMargin, OnGetVerticalMargin, &g_origGetVerticalMargin);
    bool okRadius = hooks->Install(resolved.fnCornerRadiusForMenu, OnCornerRadiusForMenu, &g_origCornerRadiusForMenu);
    bool okSep = hooks->Install(resolved.fnSeparatorCalcPrefSize, OnSeparatorCalcSize, &g_origSeparatorCalcSize);
    bool okPart = (g_off.iconsInLabel >= 0 || g_off.useOuterBorder >= 0) &&
                  hooks->Install(resolved.fnUpdateMenuPartSizes, OnUpdateMenuPartSizes, &g_origUpdateMenuPartSizes);
    bool okIconAt = g_emptyImageModelValid &&
                    hooks->Install(resolved.fnSimpleMenuGetIconAt, OnSimpleMenuGetIconAt, &g_origSimpleMenuGetIconAt);
    bool okSetIcon = g_emptyImageModelValid && g_off.vtableAppMenuItem &&
                     hooks->Install(resolved.fnMenuItemSetIcon, OnMenuItemSetIcon, &g_origMenuItemSetIcon);

    bool okPopMenu = hooks->Install(resolved.fnPopulateMenu, OnPopulateMenu, &g_origPopulateMenu);
    bool okCfgItem = hooks->Install(resolved.fnConfigureMenuItem, OnConfigureMenuItem, &g_origConfigureMenuItem);
    bool okBlock = hooks->Install(resolved.fnPopulateBlockSection, OnPopulateBlockSection, &g_origPopulateBlockSection);
    bool okFooter = hooks->Install(resolved.fnPopulateFooter, OnPopulateFooter, &g_origPopulateFooter);
    bool okHeader = hooks->Install(resolved.fnPopulateHeader, OnPopulateHeader, &g_origPopulateHeader);
    bool okDivider = hooks->Install(resolved.fnPopulateDivider, OnPopulateDivider, &g_origPopulateDivider);

    WriteLog("[ACTIVE] wtsapi32 v1.0 | scan=%llums | "
             "Margin=%s Radius=%s Sep=%s Part=%s IconAt=%s SetIcon=%s | "
             "icons_in_label=+%d outer_border=+%d parent=+%d | "
             "GlowUp(Pop=%s Cfg=%s Block=%s Footer=%s Hdr=%s Div=%s "
             "Card=+%d/+%d/+%d Action=+%d/+%d/vt+%d)",
             static_cast<unsigned long long>(elapsed),
             okMargin ? "OK" : "MISS", okRadius ? "OK" : "MISS", okSep ? "OK" : "MISS",
             okPart ? "OK" : "MISS", okIconAt ? "OK" : "MISS", okSetIcon ? "OK" : "MISS",
             g_off.iconsInLabel, g_off.useOuterBorder, g_off.parentMenuItem,
             okPopMenu ? "OK" : "MISS", okCfgItem ? "OK" : "MISS",
             okBlock ? "OK" : "MISS", okFooter ? "OK" : "MISS", okHeader ? "OK" : "MISS", okDivider ? "OK" : "MISS",
             g_off.cardFlag, g_off.cardInsetHasVal, g_off.selectedBgHasVal,
             g_off.actionChildrenData, g_off.actionChildrenCount, g_off.actionGetItemVtable);
    return 0;
}

}  // namespace

void StartPre23MenusPatch(HMODULE selfMod) {
    HANDLE hThread = CreateThread(nullptr, 0, PatchWorkerThread, selfMod, 0, nullptr);
    if (hThread) CloseHandle(hThread);
}
