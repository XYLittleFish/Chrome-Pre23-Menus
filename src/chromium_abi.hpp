#pragma once
// Chromium Win64 binary ABI contracts and pure-kernel32 module version reader.

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace chromium_abi {

// ui/gfx/geometry/size.h
struct GfxSize {
    int width;
    int height;
};
static_assert(sizeof(GfxSize) == 8, "gfx::Size must be 8 bytes");

// libc++ std::optional<size_t> passed by hidden pointer on Win64.
struct OptionalSizeT {
    uint64_t value = 0;
    uint8_t hasValue = 0;
    uint8_t pad[7] = {};
};
static_assert(sizeof(OptionalSizeT) == 16, "std::optional<size_t> must be 16 bytes");

// Over-sized zero-initialized ui::ImageModel storage (40B on Chrome 159); verified at startup via IsEmpty().
inline constexpr size_t kEmptyImageModelStorageSize = 128;

inline constexpr size_t kMaxActionChildren = 32;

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

// Reads VS_FIXEDFILEINFO from RT_VERSION resource using kernel32 only (no version.dll dependency).
inline bool ReadModuleFileVersion(HMODULE mod, char* outBuf, size_t outCap) {
    if (!mod || !outBuf || outCap < 16) return false;
    HRSRC res = FindResourceW(mod, MAKEINTRESOURCEW(1), RT_VERSION);
    if (!res) return false;
    DWORD sz = SizeofResource(mod, res);
    HGLOBAL loaded = LoadResource(mod, res);
    if (!loaded || sz < 52) return false;
    const auto* bytes = static_cast<const uint8_t*>(LockResource(loaded));
    if (!bytes) return false;

    constexpr uint32_t kVsFixedFileInfoSig = 0xFEEF04BDu;
    for (DWORD i = 0; i + 52 <= sz; i += 4) {
        uint32_t sig = 0;
        std::memcpy(&sig, bytes + i, 4);
        if (sig == kVsFixedFileInfoSig) {
            uint32_t ms = 0, ls = 0;
            std::memcpy(&ms, bytes + i + 8, 4);
            std::memcpy(&ls, bytes + i + 12, 4);
            std::snprintf(outBuf, outCap, "%u.%u.%u.%u",
                          (ms >> 16) & 0xFFFFu, ms & 0xFFFFu,
                          (ls >> 16) & 0xFFFFu, ls & 0xFFFFu);
            return true;
        }
    }
    return false;
}

}  // namespace chromium_abi
