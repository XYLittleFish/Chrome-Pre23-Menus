#pragma once
// Zero-PDB offline target locator for chrome.dll.
// Uses Chromium Views ClassMetaData strings in .rdata, PE .pdata function bounds,
// vtable walks, and call-graph analysis to resolve target functions and field offsets.

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unordered_map>
#include <vector>

#include "x64_disasm.hpp"

namespace chrome_loc {

struct ResolvedTargets {
    // Core menu hooks & helpers
    void* fnMenuConfigInstance = nullptr;
    void* fnCornerRadiusForMenu = nullptr;
    void* fnSeparatorCalcPrefSize = nullptr;
    void* fnGetVerticalMargin = nullptr;
    void* fnUpdateMenuPartSizes = nullptr;
    void* fnSimpleMenuGetIconAt = nullptr;

    // Icon helpers (ui::ImageModel + MenuItemView::SetIcon)
    void* fnMenuItemSetIcon = nullptr;
    void* fnImageModelIsEmpty = nullptr;
    void* fnImageModelIsVectorIcon = nullptr;
    void* fnImageModelCopyCtor = nullptr;
    void* fnImageModelDtor = nullptr;

    // Chrome 158+ App Menu Glow Up (ActionAppMenu)
    void* vtableAppMenuItem = nullptr;
    void* fnPopulateMenu = nullptr;
    void* fnActionAppendMenuItem = nullptr;
    void* fnConfigureMenuItem = nullptr;
    void* fnPopulateBlockSection = nullptr;
    void* fnPopulateFooter = nullptr;
    void* fnPopulateHeader = nullptr;
    void* fnPopulateDivider = nullptr;
    void* fnAppendSeparator = nullptr;
    void* fnActionItemGetVisible = nullptr;

    // Dynamically resolved struct offsets (-1 if unresolved; safely degrades at runtime)
    int iconsInLabelOffset = -1;       // views::MenuConfig::icons_in_label
    int useOuterBorderOffset = -1;     // views::MenuConfig::use_outer_border
    int parentMenuItemOffset = -1;     // views::MenuItemView::parent_menu_item_
    int cardFlagOffset = -1;           // MenuItemView::use_container_background_
    int cardInsetHasValOffset = -1;    // MenuItemView::container_horizontal_insets_.has_value
    int selectedBgHasValOffset = -1;   // MenuItemView::selected_background_color_id_.has_value
    int actionChildrenDataOffset = -1; // actions::BaseAction::children_.data
    int actionChildrenCountOffset = -1;// actions::BaseAction::children_.size
    int actionGetItemVtableOff = -1;   // BaseAction::GetActionItem() vtable slot offset
};

// Read-only PE view supporting both live loaded modules and offline mapped buffers.
class PeImage {
public:
    const uint8_t* base = nullptr;
    uint32_t textVa = 0, textSize = 0;
    uint32_t rdataVa = 0, rdataSize = 0;
    const IMAGE_RUNTIME_FUNCTION_ENTRY* pdata = nullptr;
    size_t pdataCount = 0;
    uint64_t pointerBase = 0;  // Live base address, or OptionalHeader.ImageBase for un-relocated images

    bool InitFromLoadedModule(HMODULE mod) {
        if (!mod) return false;
        base = reinterpret_cast<const uint8_t*>(mod);
        pointerBase = reinterpret_cast<uintptr_t>(base);
        return ParseHeaders();
    }

    bool InitFromMappedBuffer(const uint8_t* imageBuf, uint64_t expectedImageBase) {
        if (!imageBuf) return false;
        base = imageBuf;
        pointerBase = expectedImageBase;
        return ParseHeaders();
    }

    bool IsTextRva(uint32_t rva) const {
        return rva >= textVa && rva < textVa + textSize;
    }

    bool IsRdataRva(uint32_t rva) const {
        return rva >= rdataVa && rva < rdataVa + rdataSize;
    }

    const uint8_t* Ptr(uint32_t rva) const { return base + rva; }
    void* MutPtr(uint32_t rva) const { return const_cast<uint8_t*>(base + rva); }

    uint32_t ToRva(const uint8_t* p) const {
        return static_cast<uint32_t>(p - base);
    }

    bool PtrToTextRva(uint64_t ptrVal, uint32_t& outRva) const {
        if (ptrVal < pointerBase + textVa || ptrVal >= pointerBase + textVa + textSize) {
            return false;
        }
        outRva = static_cast<uint32_t>(ptrVal - pointerBase);
        return true;
    }

    // Binary search .pdata for the function containing rva.
    const IMAGE_RUNTIME_FUNCTION_ENTRY* FindFunction(uint32_t rva) const {
        size_t lo = 0, hi = pdataCount;
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (rva < pdata[mid].BeginAddress) hi = mid;
            else if (rva >= pdata[mid].EndAddress) lo = mid + 1;
            else return &pdata[mid];
        }
        return nullptr;
    }

    uint32_t FunctionLen(uint32_t fnRva, uint32_t fallbackMax = 512) const {
        if (const auto* rf = FindFunction(fnRva)) {
            if (rf->BeginAddress == fnRva && rf->EndAddress > rf->BeginAddress) {
                return rf->EndAddress - rf->BeginAddress;
            }
        }
        return fallbackMax;
    }

private:
    bool ParseHeaders() {
        auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return false;
        }

        const auto& excDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (excDir.VirtualAddress && excDir.Size >= sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
            pdata = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(base + excDir.VirtualAddress);
            pdataCount = excDir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        }

        auto* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            uint32_t sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
            if (std::memcmp(sec[i].Name, ".text\0", 6) == 0) {
                textVa = sec[i].VirtualAddress;
                textSize = sz;
            } else if (std::memcmp(sec[i].Name, ".rdata\0", 7) == 0) {
                rdataVa = sec[i].VirtualAddress;
                rdataSize = sz;
            }
        }
        return textVa != 0 && rdataVa != 0 && pdata != nullptr && pdataCount > 0;
    }
};

namespace detail {

// Preceding byte in .rdata may be non-null binary data (e.g. jump table), so check for non-ident char.
inline bool IsAsciiIdentChar(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == ':';
}

inline uint32_t FindExactRdataString(const PeImage& img, const char* str) {
    const size_t n = std::strlen(str);
    const uint8_t* rd = img.Ptr(img.rdataVa);
    for (uint32_t i = 0; i + n + 1 < img.rdataSize; ++i) {
        if (rd[i] == static_cast<uint8_t>(str[0]) &&
            std::memcmp(rd + i, str, n) == 0 && rd[i + n] == 0) {
            if (i == 0 || !IsAsciiIdentChar(rd[i - 1])) {
                return img.rdataVa + i;
            }
        }
    }
    return 0;
}

// Single-pass .text scan collecting `lea r64, [rip + disp32]` xrefs for up to 16 targets.
inline std::vector<std::vector<uint32_t>> FindLeaXrefsBatch(
    const PeImage& img, const std::vector<uint32_t>& targetRvas) {
    std::vector<std::vector<uint32_t>> results(targetRvas.size());
    uint32_t activeRvas[16] = {};
    size_t activeIdx[16] = {};
    size_t activeCount = 0;
    for (size_t i = 0; i < targetRvas.size() && activeCount < 16; ++i) {
        if (targetRvas[i] != 0) {
            activeRvas[activeCount] = targetRvas[i];
            activeIdx[activeCount] = i;
            ++activeCount;
        }
    }
    if (activeCount == 0) return results;

    const uint8_t* text = img.Ptr(img.textVa);
    const uint32_t limit = img.textSize > 7 ? img.textSize - 7 : 0;
    for (uint32_t i = 0; i < limit; ++i) {
        if (text[i + 1] == 0x8D && (text[i] == 0x48 || text[i] == 0x4C) &&
            (text[i + 2] & 0xC7) == 0x05) {
            int32_t disp = 0;
            std::memcpy(&disp, text + i + 3, 4);
            uint32_t dst = img.textVa + i + 7 + disp;
            for (size_t k = 0; k < activeCount; ++k) {
                if (dst == activeRvas[k]) {
                    results[activeIdx[k]].push_back(img.textVa + i);
                    break;
                }
            }
        }
    }
    return results;
}

inline std::vector<uint32_t> FindCallersInWindow(
    const PeImage& img, uint32_t targetRva, uint32_t winLo, uint32_t winHi, bool includeJmp = true) {
    std::vector<uint32_t> callers;
    if (!targetRva) return callers;
    winLo = std::max(winLo, img.textVa);
    winHi = std::min(winHi, img.textVa + img.textSize);
    if (winHi <= winLo + 5) return callers;

    const uint8_t* base = img.Ptr(winLo);
    const uint32_t len = winHi - winLo - 5;
    for (uint32_t i = 0; i <= len; ++i) {
        uint8_t op = base[i];
        if (op == 0xE8 || (includeJmp && op == 0xE9)) {
            int32_t rel = 0;
            std::memcpy(&rel, base + i + 1, 4);
            if (winLo + i + 5 + rel == targetRva) {
                uint32_t callSite = winLo + i;
                uint32_t fnBegin = callSite;
                if (const auto* rf = img.FindFunction(callSite)) {
                    fnBegin = rf->BeginAddress;
                }
                // Preserve 5-byte frameless tail-jump thunks (no .pdata entry).
                if (callSite > 0 && img.Ptr(callSite)[-1] == 0xCC && op == 0xE9) {
                    fnBegin = callSite;
                }
                if (std::find(callers.begin(), callers.end(), fnBegin) == callers.end()) {
                    callers.push_back(fnBegin);
                }
            }
        }
    }
    return callers;
}

inline std::vector<uint32_t> CollectDirectCalls(
    const PeImage& img, uint32_t fnRva, uint32_t maxBytes = 0) {
    std::vector<uint32_t> calls;
    if (!img.IsTextRva(fnRva)) return calls;
    uint32_t limit = maxBytes ? std::min(maxBytes, img.FunctionLen(fnRva, maxBytes))
                              : img.FunctionLen(fnRva, 2048);
    const uint8_t* fn = img.Ptr(fnRva);
    for (uint32_t pos = 0; pos < limit;) {
        if (pos + 1 < limit && fn[pos] == 0xCC && fn[pos + 1] == 0xCC) break;
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;
        if (const uint8_t* t = x64::DecodeCallRel32(fn + pos, insn)) {
            uint32_t tRva = img.ToRva(t);
            if (img.IsTextRva(tRva)) calls.push_back(tRva);
        }
        pos += insn.length;
    }
    return calls;
}

inline bool FunctionCallsTarget(
    const PeImage& img, uint32_t fnRva, uint32_t targetRva, uint32_t maxBytes = 640) {
    if (!fnRva || !targetRva) return false;
    auto calls = CollectDirectCalls(img, fnRva, maxBytes);
    return std::find(calls.begin(), calls.end(), targetRva) != calls.end();
}

// Single-pass .rdata index: code pointer RVA -> first .rdata location and reference count.
struct RdataPtrInfo {
    uint32_t firstRdataRva = 0;
    uint32_t count = 0;
};

using RdataPtrIndex = std::unordered_map<uint32_t, RdataPtrInfo>;

inline RdataPtrIndex BuildRdataPtrIndex(const PeImage& img) {
    RdataPtrIndex index;
    index.reserve(65536);
    const uint8_t* rd = img.Ptr(img.rdataVa);
    for (uint32_t i = 0; i + 8 <= img.rdataSize; i += 8) {
        uint64_t val = 0;
        std::memcpy(&val, rd + i, 8);
        uint32_t fnRva = 0;
        if (img.PtrToTextRva(val, fnRva)) {
            auto& entry = index[fnRva];
            if (entry.count == 0) entry.firstRdataRva = img.rdataVa + i;
            ++entry.count;
        }
    }
    return index;
}

// Resolves a Views class primary vtable and ctors from its ClassMetaData string:
//   "ClassName" -> MetaData_ctor -> GetClassMetaData() (slot 1 of MetaDataProvider vtable)
//   -> ctor referencing MetaDataProvider vtable -> first [reg+0] vtable store.
struct ViewClassInfo {
    uint32_t primaryVtableRva = 0;
    std::vector<uint32_t> ctorOrDtorRvas;
};

inline uint32_t TraceToMetaVtable(
    const PeImage& img, const RdataPtrIndex& rdataPtrIndex,
    const std::vector<uint32_t>& stringXrefs) {
    for (uint32_t xref : stringXrefs) {
        const auto* rf = img.FindFunction(xref);
        if (!rf) continue;
        std::vector<uint32_t> frontier = {rf->BeginAddress};
        std::vector<uint32_t> visited = frontier;

        for (int depth = 0; depth <= 3; ++depth) {
            for (uint32_t fn : frontier) {
                auto it = rdataPtrIndex.find(fn);
                if (it != rdataPtrIndex.end() && it->second.count == 1 &&
                    it->second.firstRdataRva >= img.rdataVa + 8) {
                    return it->second.firstRdataRva - 8;  // Slot 1 - 8 = MetaDataProvider vtable start
                }
            }
            std::vector<uint32_t> next;
            for (uint32_t fn : frontier) {
                uint32_t lo = fn > 0x10000 ? fn - 0x10000 : img.textVa;
                uint32_t hi = fn + 0x10000;
                auto callers = FindCallersInWindow(img, fn, lo, hi, true);
                for (uint32_t c : callers) {
                    if (std::find(visited.begin(), visited.end(), c) == visited.end()) {
                        visited.push_back(c);
                        next.push_back(c);
                    }
                }
            }
            frontier.swap(next);
            if (frontier.empty()) break;
        }
    }
    return 0;
}

inline uint32_t ExtractPrimaryVtableFromCtor(const PeImage& img, uint32_t fnRva) {
    uint32_t limit = std::min<uint32_t>(img.FunctionLen(fnRva, 256), 256);
    const uint8_t* fn = img.Ptr(fnRva);
    uint32_t lastRdataRva = 0;

    for (uint32_t pos = 0; pos < limit;) {
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;

        if (const uint8_t* leaTarget = x64::DecodeLeaRip(fn + pos, insn)) {
            uint32_t rva = img.ToRva(leaTarget);
            if (img.IsRdataRva(rva) && (rva % 8) == 0) {
                uint64_t slot0 = 0;
                std::memcpy(&slot0, img.Ptr(rva), 8);
                uint32_t slot0Rva = 0;
                if (img.PtrToTextRva(slot0, slot0Rva)) {
                    lastRdataRva = rva;
                }
            }
        } else if (lastRdataRva != 0 && insn.map == 0 && insn.opcode == 0x89 &&
                   (insn.rex & 0x08) != 0 && insn.hasModRm &&
                   (insn.modRm >> 6) == 0 && !insn.isRipRelative) {
            return lastRdataRva;  // mov qword ptr [reg], reg -> primary vtable store
        }
        pos += insn.length;
    }
    return 0;
}

inline std::vector<uint32_t> ReadVtableSlots(
    const PeImage& img, uint32_t vtableRva, size_t maxSlots = 128) {
    std::vector<uint32_t> slots;
    if (!img.IsRdataRva(vtableRva)) return slots;
    for (size_t i = 0; i < maxSlots; ++i) {
        uint32_t rva = vtableRva + static_cast<uint32_t>(i * 8);
        if (rva + 8 > img.rdataVa + img.rdataSize) break;
        uint64_t val = 0;
        std::memcpy(&val, img.Ptr(rva), 8);
        uint32_t fnRva = 0;
        if (!img.PtrToTextRva(val, fnRva)) break;
        slots.push_back(fnRva);
    }
    return slots;
}

// MenuSeparator::CalculatePreferredSize: stores kMenuSeparatorWidth (10) and first calls MenuConfig::instance().
inline bool FindSeparatorCalcPrefAndMenuConfig(
    const PeImage& img, uint32_t sepVtableRva,
    uint32_t& outCalcPrefRva, size_t& outCalcPrefSlot, uint32_t& outMenuConfigInstRva) {
    auto slots = ReadVtableSlots(img, sepVtableRva, 128);
    for (size_t s = 0; s < slots.size(); ++s) {
        uint32_t fnRva = slots[s];
        uint32_t len = img.FunctionLen(fnRva, 0);
        if (len < 40 || len > 160) continue;

        const uint8_t* fn = img.Ptr(fnRva);
        bool storesWidth10 = false;
        uint32_t firstCall = 0;
        for (uint32_t pos = 0; pos < len;) {
            x64::Insn insn;
            if (!x64::Decode(fn + pos, len - pos, insn)) break;
            if (!firstCall) {
                if (const uint8_t* t = x64::DecodeCallRel32(fn + pos, insn)) {
                    uint32_t tRva = img.ToRva(t);
                    if (img.IsTextRva(tRva)) firstCall = tRva;
                }
            }
            if (insn.map == 0 && insn.opcode == 0xC7 && insn.immSize == 4 &&
                ((insn.modRm >> 3) & 7) == 0) {
                uint32_t imm = 0;
                std::memcpy(&imm, fn + pos + insn.immOffset, 4);
                if (imm == 10) storesWidth10 = true;
            }
            pos += insn.length;
        }
        if (storesWidth10 && firstCall != 0) {
            outCalcPrefRva = fnRva;
            outCalcPrefSlot = s;
            outMenuConfigInstRva = firstCall;
            return true;
        }
    }
    return false;
}

// MenuScrollViewContainer::OnThemeChanged -> CreateBorder -> CreateDefaultBorder -> use_outer_border.
inline int ResolveUseOuterBorderFromScrollVtable(const PeImage& img, uint32_t scrollVtableRva) {
    auto slots = ReadVtableSlots(img, scrollVtableRva, 128);
    for (uint32_t fnRva : slots) {
        uint32_t len = img.FunctionLen(fnRva, 64);
        if (len > 48) continue;
        const uint8_t* fn = img.Ptr(fnRva);

        uint32_t createBorder = 0;
        for (uint32_t pos = 0; pos < len;) {
            x64::Insn insn;
            if (!x64::Decode(fn + pos, len - pos, insn)) break;
            if (const uint8_t* t = x64::DecodeJmpRel32(fn + pos, insn)) {
                uint32_t tRva = img.ToRva(t);
                if (img.IsTextRva(tRva) && std::llabs(int64_t(tRva) - fnRva) < 0x4000) {
                    createBorder = tRva;
                    break;
                }
            }
            pos += insn.length;
        }
        if (!createBorder) continue;

        // CreateBorder tail-jumps to CreateBubbleBorder (1st) and CreateDefaultBorder (2nd).
        const uint8_t* cb = img.Ptr(createBorder);
        uint32_t cbLen = img.FunctionLen(createBorder, 96);
        if (cbLen > 128) continue;
        uint32_t createDefaultBorder = 0;
        int jmpCount = 0;
        for (uint32_t pos = 0; pos < cbLen;) {
            x64::Insn insn;
            if (!x64::Decode(cb + pos, cbLen - pos, insn)) break;
            if (const uint8_t* t = x64::DecodeJmpRel32(cb + pos, insn)) {
                uint32_t tRva = img.ToRva(t);
                if (img.IsTextRva(tRva) && std::llabs(int64_t(tRva) - createBorder) < 0x4000) {
                    if (++jmpCount == 2) {
                        createDefaultBorder = tRva;
                        break;
                    }
                }
            }
            pos += insn.length;
        }
        if (!createDefaultBorder) continue;

        const uint8_t* cdb = img.Ptr(createDefaultBorder);
        uint32_t cdbLen = img.FunctionLen(createDefaultBorder, 512);
        if (cdbLen < 128) continue;
        for (uint32_t pos = 0; pos < cdbLen;) {
            x64::Insn insn;
            if (!x64::Decode(cdb + pos, cdbLen - pos, insn)) break;
            int disp = 0;
            uint8_t imm = 0;
            if (x64::DecodeCmpByteMemImm(cdb + pos, insn, 64, 512, disp, imm) && imm == 0) {
                return disp;
            }
            pos += insn.length;
        }
    }
    return -1;
}

// MenuScrollViewContainer::OnPaintBackground calls MenuConfig::instance() then CornerRadiusForMenu().
inline uint32_t FindCornerRadiusForMenu(
    const PeImage& img, uint32_t scrollVtableRva, uint32_t menuConfigInstRva) {
    auto slots = ReadVtableSlots(img, scrollVtableRva, 128);
    for (uint32_t fnRva : slots) {
        auto calls = CollectDirectCalls(img, fnRva, 512);
        for (size_t i = 0; i < calls.size(); ++i) {
            if (calls[i] != menuConfigInstRva) continue;
            for (size_t j = i + 1; j < calls.size() && j <= i + 4; ++j) {
                if (calls[j] != menuConfigInstRva &&
                    std::llabs(int64_t(calls[j]) - menuConfigInstRva) <= 0x2000) {
                    return calls[j];
                }
            }
        }
    }
    return 0;
}

// MenuItemView::CalculatePreferredSize -> CalculateDimensions -> consecutive GetVerticalMargin calls
// and root-walk `mov reg, [reg + parent_menu_item_]`.
inline bool FindVerticalMarginAndParentOffset(
    const PeImage& img, uint32_t menuItemCalcPrefRva, uint32_t menuConfigInstRva,
    uint32_t& outGetVerticalMarginRva, int& outParentOffset) {
    auto calls = CollectDirectCalls(img, menuItemCalcPrefRva, 320);
    uint32_t calcDims = 0;
    for (uint32_t c : calls) {
        if (std::llabs(int64_t(c) - menuItemCalcPrefRva) <= 0x10000 &&
            img.FunctionLen(c, 0) >= 800) {
            calcDims = c;
            break;
        }
    }
    if (!calcDims) return false;

    const uint8_t* fn = img.Ptr(calcDims);
    uint32_t limit = img.FunctionLen(calcDims, 1800);
    uint32_t prevTarget = 0;
    uint32_t prevPos = 0;

    for (uint32_t pos = 0; pos < limit;) {
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;

        if (outParentOffset < 0) {
            int disp = 0;
            if (x64::DecodeReg64MemOp(insn, 0x8B, -1, 512, 1200, disp) && (disp % 8) == 0) {
                int dstReg = ((insn.modRm >> 3) & 7) | ((insn.rex & 4) ? 8 : 0);
                int baseReg = (insn.modRm & 7) | ((insn.rex & 1) ? 8 : 0);
                if (dstReg == baseReg) {
                    outParentOffset = disp;
                }
            }
        }

        if (const uint8_t* t = x64::DecodeCallRel32(fn + pos, insn)) {
            uint32_t tRva = img.ToRva(t);
            if (img.IsTextRva(tRva) && std::llabs(int64_t(tRva) - menuItemCalcPrefRva) <= 0x20000) {
                if (tRva == prevTarget && (pos - prevPos) <= 64 &&
                    FunctionCallsTarget(img, tRva, menuConfigInstRva, 192)) {
                    outGetVerticalMarginRva = tRva;
                    return true;
                }
                prevTarget = tRva;
                prevPos = pos;
            }
        }
        pos += insn.length;
    }
    return false;
}

// SubmenuView::UpdateMenuPartSizes calls MenuConfig::instance() and checks icons_in_label >= 3 times.
inline bool FindUpdateMenuPartSizesAndIconsInLabel(
    const PeImage& img, uint32_t submenuCalcPrefRva, uint32_t menuConfigInstRva,
    uint32_t& outUpdatePartSizesRva, int& outIconsInLabelOffset) {
    uint32_t winLo = submenuCalcPrefRva > 0x4000 ? submenuCalcPrefRva - 0x4000 : img.textVa;
    uint32_t winHi = submenuCalcPrefRva + 0x4000;

    for (size_t i = 0; i < img.pdataCount; ++i) {
        uint32_t fnRva = img.pdata[i].BeginAddress;
        if (fnRva < winLo) continue;
        if (fnRva >= winHi) break;
        uint32_t len = img.pdata[i].EndAddress - fnRva;
        if (len < 300 || len > 1600) continue;

        const uint8_t* fn = img.Ptr(fnRva);
        bool callsCfg = false;
        int cmpCnt[512] = {};
        for (uint32_t pos = 0; pos < len;) {
            x64::Insn insn;
            if (!x64::Decode(fn + pos, len - pos, insn)) break;
            if (const uint8_t* t = x64::DecodeCallRel32(fn + pos, insn)) {
                if (img.ToRva(t) == menuConfigInstRva) callsCfg = true;
            } else {
                int disp = 0;
                uint8_t imm = 0;
                if (x64::DecodeCmpByteMemImm(fn + pos, insn, 64, 512, disp, imm)) {
                    ++cmpCnt[disp];
                }
            }
            pos += insn.length;
        }
        if (!callsCfg) continue;
        for (int d = 64; d < 512; ++d) {
            if (cmpCnt[d] >= 3) {
                outUpdatePartSizesRva = fnRva;
                outIconsInLabelOffset = d;
                return true;
            }
        }
    }
    return false;
}

// ui::SimpleMenuModel::GetIconAt: matches empty ui::ImageModel libc++ std::variant init
// (`mov byte ptr [reg], 0; mov byte ptr [reg + 0x20], -1`). Requires a unique match.
inline uint32_t FindSimpleMenuModelGetIconAt(
    const PeImage& img, const RdataPtrIndex& rdataPtrIndex) {
    uint32_t matched = 0;
    for (const auto& [rva, info] : rdataPtrIndex) {
        if (info.count < 10) continue;
        const auto* rf = img.FindFunction(rva);
        if (!rf || rf->BeginAddress != rva) continue;
        uint32_t len = rf->EndAddress - rf->BeginAddress;
        if (len < 80 || len > 320) continue;

        const uint8_t* fn = img.Ptr(rva);
        for (uint32_t i = 0; i + 7 <= len; ++i) {
            if (fn[i] == 0xC6 && fn[i + 2] == 0x00 && fn[i + 3] == 0xC6 &&
                fn[i + 5] == 0x20 && fn[i + 6] == 0xFF &&
                (fn[i + 1] & 0xF8) == 0x00 && (fn[i + 4] & 0xF8) == 0x40 &&
                (fn[i + 1] & 7) == (fn[i + 4] & 7)) {
                if (matched != 0) return 0;  // Ambiguous
                matched = rva;
                break;
            }
        }
    }
    return matched;
}

// Resolves MenuItemView::SetIcon and ui::ImageModel helpers via AppMenuItemView::GetActionViewInterface.
inline void ResolveImageModelAndSetIcon(
    const PeImage& img, uint32_t appMenuItemVtableRva, ResolvedTargets& out) {
    auto slots = ReadVtableSlots(img, appMenuItemVtableRva, 128);
    uint32_t appActionChangedRva = 0;

    for (uint32_t fnRva : slots) {
        uint32_t len = img.FunctionLen(fnRva, 0);
        if (len < 36 || len > 96) continue;
        const uint8_t* fn = img.Ptr(fnRva);
        bool alloc16 = false;
        uint32_t ifaceVtbl = 0;
        for (uint32_t pos = 0; pos < len;) {
            x64::Insn insn;
            if (!x64::Decode(fn + pos, len - pos, insn)) break;
            if (insn.map == 0 && insn.opcode == 0xB9 && insn.immSize == 4) {
                uint32_t imm = 0;
                std::memcpy(&imm, fn + pos + insn.immOffset, 4);
                if (imm == 16) alloc16 = true;
            } else if (const uint8_t* lea = x64::DecodeLeaRip(fn + pos, insn)) {
                uint32_t rva = img.ToRva(lea);
                if (img.IsRdataRva(rva) && (rva % 8) == 0) ifaceVtbl = rva;
            }
            pos += insn.length;
        }
        if (alloc16 && ifaceVtbl) {
            auto ifaceSlots = ReadVtableSlots(img, ifaceVtbl, 4);
            if (ifaceSlots.size() >= 2 && img.FunctionLen(ifaceSlots[1], 0) >= 300) {
                appActionChangedRva = ifaceSlots[1];  // Slot 1: ActionItemChangedImpl
                break;
            }
        }
    }
    if (!appActionChangedRva) return;

    auto appCalls = CollectDirectCalls(img, appActionChangedRva, 700);
    if (appCalls.empty()) return;

    // Base MenuItemActionViewInterface::ActionItemChangedImpl calls:
    // GetImage -> IsEmpty -> GetImage -> SetIcon.
    uint32_t baseChangedRva = appCalls[0];
    auto baseCalls = CollectDirectCalls(img, baseChangedRva, 512);
    uint32_t setIconRva = 0;
    for (size_t i = 0; i + 3 < baseCalls.size(); ++i) {
        if (baseCalls[i] == baseCalls[i + 2] && baseCalls[i] != baseCalls[i + 1]) {
            out.fnImageModelIsEmpty = img.MutPtr(baseCalls[i + 1]);
            setIconRva = baseCalls[i + 3];
            out.fnMenuItemSetIcon = img.MutPtr(setIconRva);
            break;
        }
    }
    if (!setIconRva) return;

    // Surrounding SetIcon: StandardizeMenuIcon (prev) and ImageModel::~ImageModel (next).
    for (size_t i = 1; i + 1 < appCalls.size(); ++i) {
        if (appCalls[i] == setIconRva) {
            uint32_t stdIconRva = appCalls[i - 1];
            out.fnImageModelDtor = img.MutPtr(appCalls[i + 1]);
            // Stop at ret (0xC3) to skip trailing __security_check_cookie.
            uint32_t firstCall = 0;
            uint32_t lastCallBeforeRet = 0;
            const uint8_t* fn = img.Ptr(stdIconRva);
            uint32_t limit = img.FunctionLen(stdIconRva, 512);
            for (uint32_t pos = 0; pos < limit;) {
                x64::Insn insn;
                if (!x64::Decode(fn + pos, limit - pos, insn)) break;
                if (insn.map == 0 && insn.opcode == 0xC3) break;
                if (const uint8_t* t = x64::DecodeCallRel32(fn + pos, insn)) {
                    uint32_t tRva = img.ToRva(t);
                    if (img.IsTextRva(tRva)) {
                        if (!firstCall) firstCall = tRva;
                        lastCallBeforeRet = tRva;
                    }
                }
                pos += insn.length;
            }
            if (firstCall && lastCallBeforeRet && firstCall != lastCallBeforeRet) {
                out.fnImageModelIsVectorIcon = img.MutPtr(firstCall);
                out.fnImageModelCopyCtor = img.MutPtr(lastCallBeforeRet);
            }
            break;
        }
    }
}

// Extracts card layout field offsets from ActionAppMenu::ConfigureMenuItem:
// optional<int> inset (+4 has_value), bool cardFlag (=1), optional<ColorId> selectedBg (+4 has_value).
inline void ResolveCardOffsetsFromConfigure(
    const PeImage& img, uint32_t configureRva, ResolvedTargets& out) {
    const uint8_t* fn = img.Ptr(configureRva);
    uint32_t limit = img.FunctionLen(configureRva, 640);
    int lastQwordDisp = -1;
    bool seenCardFlag = false;

    for (uint32_t pos = 0; pos < limit;) {
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;

        if (!seenCardFlag) {
            int qDisp = 0;
            if (x64::DecodeMovQwordMemReg(insn, 512, 4096, qDisp)) {
                lastQwordDisp = qDisp;
            }
            int bDisp = 0;
            uint8_t imm = 0;
            if (x64::DecodeByteMemImm(fn + pos, insn, 0xC6, 0, 512, 4096, bDisp, imm) &&
                imm == 1) {
                out.cardFlagOffset = bDisp;
                if (lastQwordDisp >= 512 && lastQwordDisp < bDisp && bDisp - lastQwordDisp <= 32) {
                    out.cardInsetHasValOffset = lastQwordDisp + 4;
                }
                seenCardFlag = true;
            }
        } else {
            int qDisp = 0;
            if (x64::DecodeMovQwordMemReg(
                    insn, out.cardFlagOffset + 1, out.cardFlagOffset + 64, qDisp)) {
                out.selectedBgHasValOffset = qDisp + 4;
                break;
            }
        }
        pos += insn.length;
    }
}

// Extracts BaseAction::children_ (data/count) and GetActionItem() vtable slot from PopulateMenu.
inline void ResolveActionChildrenOffsets(
    const PeImage& img, uint32_t populateMenuRva, uint32_t getVisibleRva, ResolvedTargets& out) {
    const uint8_t* fn = img.Ptr(populateMenuRva);
    uint32_t limit = img.FunctionLen(populateMenuRva, 512);

    // Arg3 (r8 = reg 8) is BaseAction* action.
    for (uint32_t pos = 0; pos < std::min<uint32_t>(limit, 96);) {
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;
        int disp = 0;
        if (out.actionChildrenCountOffset < 0 &&
            x64::DecodeReg64MemOp(insn, 0x8B, 8, 32, 256, disp)) {
            out.actionChildrenCountOffset = disp;
        } else if (out.actionChildrenCountOffset >= 8 && out.actionChildrenDataOffset < 0 &&
                   x64::DecodeReg64MemOp(insn, 0x8D, 8, 32, 256, disp) &&
                   disp == out.actionChildrenCountOffset - 8) {
            out.actionChildrenDataOffset = disp;
            break;
        }
        pos += insn.length;
    }

    if (!getVisibleRva) return;
    int lastVtblDisp = -1;
    for (uint32_t pos = 0; pos < std::min<uint32_t>(limit, 256);) {
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;
        if (const uint8_t* t = x64::DecodeCallRel32(fn + pos, insn)) {
            if (img.ToRva(t) == getVisibleRva) {
                out.actionGetItemVtableOff = lastVtblDisp;
                break;
            }
        }
        int disp = 0;
        if (x64::DecodeReg64MemOp(insn, 0x8B, -1, 8, 128, disp) && (disp % 8) == 0) {
            lastVtblDisp = disp;
        }
        pos += insn.length;
    }
}

// Resolves Chrome 158+ ActionAppMenu (App Menu Glow Up) entry points and helpers.
inline void ResolveGlowUpTargets(
    const PeImage& img,
    const ViewClassInfo& blockInfo,
    const ViewClassInfo& footerInfo,
    uint32_t menuAreaAnchorRva,
    ResolvedTargets& out) {
    // PopulateBlockSection is the sole caller of AppMenuBlockView ctor.
    uint32_t popBlock = 0;
    for (uint32_t fn : blockInfo.ctorOrDtorRvas) {
        auto callers = FindCallersInWindow(img, fn, fn > 0x20000 ? fn - 0x20000 : img.textVa, fn + 0x20000, false);
        if (callers.size() == 1 && img.FunctionLen(callers[0], 0) >= 250) {
            popBlock = callers[0];
            break;
        }
    }

    // PopulateFooter is the sole caller of AppMenuFooterView ctor.
    uint32_t popFooter = 0;
    for (uint32_t fn : footerInfo.ctorOrDtorRvas) {
        auto callers = FindCallersInWindow(img, fn, fn > 0x20000 ? fn - 0x20000 : img.textVa, fn + 0x20000, false);
        if (callers.size() == 1 && img.FunctionLen(callers[0], 0) >= 250) {
            popFooter = callers[0];
            break;
        }
    }
    if (!popBlock || !popFooter) return;

    out.fnPopulateBlockSection = img.MutPtr(popBlock);
    out.fnPopulateFooter = img.MutPtr(popFooter);

    // PopulateMenu calls both PopulateBlockSection and PopulateFooter.
    uint32_t lo = popBlock > 0x10000 ? popBlock - 0x10000 : img.textVa;
    uint32_t hi = popBlock + 0x10000;
    auto blockCallers = FindCallersInWindow(img, popBlock, lo, hi, false);
    uint32_t popMenu = 0;
    for (uint32_t c : blockCallers) {
        if (FunctionCallsTarget(img, c, popFooter, 768)) {
            popMenu = c;
            break;
        }
    }
    if (!popMenu) return;
    out.fnPopulateMenu = img.MutPtr(popMenu);

    auto menuCalls = CollectDirectCalls(img, popMenu, 768);
    uint32_t getVisibleRva = 0;
    uint32_t popDivider = 0;
    uint32_t popHeader = 0;
    uint32_t actionAppendItem = 0;
    uint32_t configureItem = 0;

    uint32_t setIsPinnedRva = 0;
    for (uint32_t c : CollectDirectCalls(img, popFooter, 640)) {
        if (std::llabs(int64_t(c) - menuAreaAnchorRva) <= 0x20000 && img.FunctionLen(c, 0) < 96) {
            setIsPinnedRva = c;
        }
    }

    for (size_t i = 0; i < menuCalls.size(); ++i) {
        uint32_t c = menuCalls[i];
        if (c == popMenu || c == popBlock || c == popFooter) continue;

        if (!getVisibleRva && std::llabs(int64_t(c) - popMenu) > 0x100000 &&
            img.FunctionLen(c, 0) <= 32) {
            getVisibleRva = c;
            continue;
        }

        if (std::llabs(int64_t(c) - popMenu) > 0x20000) continue;
        uint32_t cLen = img.FunctionLen(c, 0);

        if (!popDivider && cLen >= 40 && cLen <= 128) {
            for (uint32_t dc : CollectDirectCalls(img, c, 128)) {
                if (std::llabs(int64_t(dc) - menuAreaAnchorRva) <= 0x20000) {
                    popDivider = c;
                    out.fnAppendSeparator = img.MutPtr(dc);
                    break;
                }
            }
            if (popDivider) continue;
        }

        if (!configureItem && cLen >= 300 && cLen <= 800) {
            const uint8_t* cf = img.Ptr(c);
            for (uint32_t pos = 0; pos < cLen;) {
                x64::Insn insn;
                if (!x64::Decode(cf + pos, cLen - pos, insn)) break;
                int disp = 0;
                uint8_t imm = 0;
                if (x64::DecodeByteMemImm(cf + pos, insn, 0xC6, 0, 512, 4096, disp, imm) &&
                    imm == 1) {
                    configureItem = c;
                    break;
                }
                pos += insn.length;
            }
            if (configureItem) continue;
        }

        if (!popHeader && cLen >= 400 && cLen <= 900 &&
            (!setIsPinnedRva || !FunctionCallsTarget(img, c, setIsPinnedRva, 400))) {
            bool callsMenuArea = false;
            for (uint32_t hc : CollectDirectCalls(img, c, 320)) {
                if (std::llabs(int64_t(hc) - menuAreaAnchorRva) <= 0x20000) {
                    callsMenuArea = true;
                    break;
                }
            }
            if (callsMenuArea) {
                popHeader = c;
                continue;
            }
        }
    }

    // ActionAppMenu::AppendMenuItem is shared by PopulateMenu and UpdateMenuItem (the other caller of ConfigureMenuItem).
    if (configureItem) {
        out.fnConfigureMenuItem = img.MutPtr(configureItem);
        ResolveCardOffsetsFromConfigure(img, configureItem, out);

        auto cfgCallers = FindCallersInWindow(
            img, configureItem, popMenu > 0x10000 ? popMenu - 0x10000 : img.textVa, popMenu + 0x10000, false);
        uint32_t updateItem = 0;
        for (uint32_t cc : cfgCallers) {
            if (cc != popMenu) {
                updateItem = cc;
                break;
            }
        }
        if (updateItem) {
            auto updCalls = CollectDirectCalls(img, updateItem, 1200);
            for (uint32_t mc : menuCalls) {
                if (mc != popMenu && mc != configureItem &&
                    std::llabs(int64_t(mc) - popMenu) <= 0x20000 &&
                    img.FunctionLen(mc, 0) >= 500 &&
                    std::find(updCalls.begin(), updCalls.end(), mc) != updCalls.end()) {
                    actionAppendItem = mc;
                    break;
                }
            }
        }
    }

    if (popDivider) out.fnPopulateDivider = img.MutPtr(popDivider);
    if (popHeader) out.fnPopulateHeader = img.MutPtr(popHeader);
    if (actionAppendItem) out.fnActionAppendMenuItem = img.MutPtr(actionAppendItem);
    if (getVisibleRva) out.fnActionItemGetVisible = img.MutPtr(getVisibleRva);
    ResolveActionChildrenOffsets(img, popMenu, getVisibleRva, out);
}

}  // namespace detail

inline bool LocateAll(const PeImage& img, ResolvedTargets& out) {
    out = {};

    const char* classNames[] = {
        "MenuSeparator",            // 0
        "MenuScrollViewContainer",  // 1
        "SubmenuView",              // 2
        "MenuItemView",             // 3
        "AppMenuBlockView",         // 4
        "AppMenuFooterView",        // 5
        "AppMenuItemView",          // 6
    };
    constexpr size_t kNumClasses = 7;

    std::vector<uint32_t> strRvas(kNumClasses, 0);
    for (size_t i = 0; i < kNumClasses; ++i) {
        strRvas[i] = detail::FindExactRdataString(img, classNames[i]);
    }
    auto rdataPtrIndex = detail::BuildRdataPtrIndex(img);
    auto strXrefs = detail::FindLeaXrefsBatch(img, strRvas);

    std::vector<uint32_t> metaVtables(kNumClasses, 0);
    for (size_t i = 0; i < kNumClasses; ++i) {
        metaVtables[i] = detail::TraceToMetaVtable(img, rdataPtrIndex, strXrefs[i]);
    }

    auto metaXrefs = detail::FindLeaXrefsBatch(img, metaVtables);
    detail::ViewClassInfo cls[kNumClasses];
    for (size_t i = 0; i < kNumClasses; ++i) {
        for (uint32_t x : metaXrefs[i]) {
            const auto* rf = img.FindFunction(x);
            if (!rf) continue;
            if (std::find(cls[i].ctorOrDtorRvas.begin(), cls[i].ctorOrDtorRvas.end(), rf->BeginAddress) ==
                cls[i].ctorOrDtorRvas.end()) {
                cls[i].ctorOrDtorRvas.push_back(rf->BeginAddress);
                if (!cls[i].primaryVtableRva) {
                    cls[i].primaryVtableRva = detail::ExtractPrimaryVtableFromCtor(img, rf->BeginAddress);
                }
            }
        }
    }

    uint32_t sepCalcPrefRva = 0;
    size_t calcPrefSlot = 0;
    uint32_t menuConfigInstRva = 0;
    if (cls[0].primaryVtableRva &&
        detail::FindSeparatorCalcPrefAndMenuConfig(
            img, cls[0].primaryVtableRva, sepCalcPrefRva, calcPrefSlot, menuConfigInstRva)) {
        out.fnSeparatorCalcPrefSize = img.MutPtr(sepCalcPrefRva);
        out.fnMenuConfigInstance = img.MutPtr(menuConfigInstRva);
    }

    if (cls[1].primaryVtableRva) {
        out.useOuterBorderOffset =
            detail::ResolveUseOuterBorderFromScrollVtable(img, cls[1].primaryVtableRva);
        if (menuConfigInstRva) {
            if (uint32_t rva = detail::FindCornerRadiusForMenu(
                    img, cls[1].primaryVtableRva, menuConfigInstRva)) {
                out.fnCornerRadiusForMenu = img.MutPtr(rva);
            }
        }
    }

    // MenuItemView and SubmenuView share the views::View::CalculatePreferredSize vtable slot.
    if (cls[3].primaryVtableRva && calcPrefSlot > 0 && menuConfigInstRva) {
        auto itemSlots = detail::ReadVtableSlots(img, cls[3].primaryVtableRva, calcPrefSlot + 1);
        if (calcPrefSlot < itemSlots.size()) {
            uint32_t vmRva = 0;
            if (detail::FindVerticalMarginAndParentOffset(
                    img, itemSlots[calcPrefSlot], menuConfigInstRva, vmRva, out.parentMenuItemOffset)) {
                out.fnGetVerticalMargin = img.MutPtr(vmRva);
            }
        }
    }

    if (cls[2].primaryVtableRva && calcPrefSlot > 0 && menuConfigInstRva) {
        auto subSlots = detail::ReadVtableSlots(img, cls[2].primaryVtableRva, calcPrefSlot + 1);
        if (calcPrefSlot < subSlots.size()) {
            uint32_t upsRva = 0;
            if (detail::FindUpdateMenuPartSizesAndIconsInLabel(
                    img, subSlots[calcPrefSlot], menuConfigInstRva, upsRva, out.iconsInLabelOffset)) {
                out.fnUpdateMenuPartSizes = img.MutPtr(upsRva);
            }
        }
    }

    if (uint32_t iconAtRva = detail::FindSimpleMenuModelGetIconAt(img, rdataPtrIndex)) {
        out.fnSimpleMenuGetIconAt = img.MutPtr(iconAtRva);
    }

    if (cls[6].primaryVtableRva) {
        out.vtableAppMenuItem = img.MutPtr(cls[6].primaryVtableRva);
        detail::ResolveImageModelAndSetIcon(img, cls[6].primaryVtableRva, out);
    }

    if (sepCalcPrefRva) {
        detail::ResolveGlowUpTargets(img, cls[4], cls[5], sepCalcPrefRva, out);
    }

    return out.fnMenuConfigInstance != nullptr || out.fnGetVerticalMargin != nullptr ||
           out.fnCornerRadiusForMenu != nullptr;
}

}  // namespace chrome_loc
