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

inline std::vector<uint32_t> FindAllExactRdataStrings(const PeImage& img, const char* str) {
    std::vector<uint32_t> out;
    const size_t n = std::strlen(str);
    const uint8_t* rd = img.Ptr(img.rdataVa);
    for (uint32_t i = 0; i + n + 1 < img.rdataSize; ++i) {
        if (rd[i] == static_cast<uint8_t>(str[0]) &&
            std::memcmp(rd + i, str, n) == 0 && rd[i + n] == 0) {
            if (i == 0 || !IsAsciiIdentChar(rd[i - 1])) {
                out.push_back(img.rdataVa + i);
            }
        }
    }
    return out;
}

// Single-pass .text scan collecting `lea r64, [rip + disp32]` xrefs for arbitrary target RVAs.
inline std::vector<std::vector<uint32_t>> FindLeaXrefsBatch(
    const PeImage& img, const std::vector<uint32_t>& targetRvas) {
    std::vector<std::vector<uint32_t>> results(targetRvas.size());
    std::unordered_map<uint32_t, size_t> targetMap;
    targetMap.reserve(targetRvas.size() * 2 + 1);
    for (size_t i = 0; i < targetRvas.size(); ++i) {
        if (targetRvas[i] != 0) targetMap[targetRvas[i]] = i;
    }
    if (targetMap.empty()) return results;

    // Fast path for small batches (<= 32): linear scan over contiguous stack array beats hashing.
    uint32_t activeRvas[32] = {};
    size_t activeIdx[32] = {};
    size_t activeCount = 0;
    const bool useFastArray = targetMap.size() <= 32;
    if (useFastArray) {
        for (const auto& [rva, idx] : targetMap) {
            activeRvas[activeCount] = rva;
            activeIdx[activeCount] = idx;
            ++activeCount;
        }
    }

    const uint8_t* text = img.Ptr(img.textVa);
    const uint32_t limit = img.textSize > 7 ? img.textSize - 7 : 0;
    for (uint32_t i = 0; i < limit; ++i) {
        if (text[i + 1] == 0x8D && (text[i] == 0x48 || text[i] == 0x4C) &&
            (text[i + 2] & 0xC7) == 0x05) {
            int32_t disp = 0;
            std::memcpy(&disp, text + i + 3, 4);
            uint32_t dst = img.textVa + i + 7 + disp;
            if (useFastArray) {
                for (size_t k = 0; k < activeCount; ++k) {
                    if (dst == activeRvas[k]) {
                        results[activeIdx[k]].push_back(img.textVa + i);
                        break;
                    }
                }
            } else {
                auto it = targetMap.find(dst);
                if (it != targetMap.end()) {
                    results[it->second].push_back(img.textVa + i);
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
    const PeImage& img, uint32_t fnRva, uint32_t maxBytes = 0, bool includeTailJmp = false) {
    std::vector<uint32_t> calls;
    if (!img.IsTextRva(fnRva)) return calls;
    uint32_t limit = maxBytes ? std::min(maxBytes, img.FunctionLen(fnRva, maxBytes))
                              : img.FunctionLen(fnRva, 4096);
    const uint8_t* fn = img.Ptr(fnRva);
    for (uint32_t pos = 0; pos < limit;) {
        if (pos + 1 < limit && fn[pos] == 0xCC && fn[pos + 1] == 0xCC) break;
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;
        const uint8_t* t = x64::DecodeCallRel32(fn + pos, insn);
        if (!t && includeTailJmp) {
            const uint8_t* jt = x64::DecodeJmpRel32(fn + pos, insn);
            if (jt) {
                uint32_t jRva = img.ToRva(jt);
                if (jRva < fnRva || jRva >= fnRva + limit) t = jt;
            }
        }
        if (t) {
            uint32_t tRva = img.ToRva(t);
            if (img.IsTextRva(tRva)) calls.push_back(tRva);
        }
        pos += insn.length;
    }
    return calls;
}

inline bool FunctionCallsTarget(
    const PeImage& img, uint32_t fnRva, uint32_t targetRva, uint32_t maxBytes = 0) {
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
        if (len < 32 || len > 320) continue;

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

// MenuScrollViewContainer::OnPaintBackground calls MenuConfig::instance() then CornerRadiusForMenu().
inline uint32_t FindCornerRadiusForMenu(
    const PeImage& img, uint32_t scrollVtableRva, uint32_t menuConfigInstRva) {
    auto slots = ReadVtableSlots(img, scrollVtableRva, 128);
    uint32_t bestRva = 0;
    int64_t bestDist = 0x10001;
    for (uint32_t fnRva : slots) {
        auto calls = CollectDirectCalls(img, fnRva, 0);
        for (size_t i = 0; i < calls.size(); ++i) {
            if (calls[i] != menuConfigInstRva) continue;
            for (size_t j = i + 1; j < calls.size() && j <= i + 4; ++j) {
                int64_t dist = std::llabs(int64_t(calls[j]) - menuConfigInstRva);
                if (calls[j] != menuConfigInstRva && dist <= 0x10000 && dist < bestDist) {
                    uint32_t cLen = img.FunctionLen(calls[j], 0);
                    if (cLen >= 32 && cLen <= 512) {
                        bestDist = dist;
                        bestRva = calls[j];
                    }
                }
            }
        }
    }
    return bestRva;
}

// MenuScrollViewContainer::OnThemeChanged -> CreateBorder -> CreateDefaultBorder -> use_outer_border.
inline int ResolveUseOuterBorderFromScrollVtable(
    const PeImage& img, uint32_t scrollVtableRva, uint32_t menuConfigInstRva, uint32_t cornerRadiusRva) {
    auto extractFromBorderFn = [&](uint32_t cdbRva) -> int {
        const uint8_t* cdb = img.Ptr(cdbRva);
        uint32_t cdbLen = img.FunctionLen(cdbRva, 0);
        if (cdbLen < 128) return -1;
        bool seenMenuConfig = false;
        uint16_t cfgRegMask = 0;
        for (uint32_t pos = 0; pos < cdbLen;) {
            x64::Insn insn;
            if (!x64::Decode(cdb + pos, cdbLen - pos, insn)) break;
            if (const uint8_t* t = x64::DecodeCallRel32(cdb + pos, insn)) {
                if (img.ToRva(t) == menuConfigInstRva) {
                    seenMenuConfig = true;
                    cfgRegMask = (1u << 0);  // rax holds MenuConfig*
                } else {
                    cfgRegMask &= ~static_cast<uint16_t>(0x0F07u);  // Win64 call clobbers volatile regs
                }
            } else if (seenMenuConfig) {
                // Track `mov r64, r64` copies of MenuConfig* (e.g. mov rbx, rax / mov r15, rax).
                if (insn.map == 0 && (insn.opcode == 0x89 || insn.opcode == 0x8B) &&
                    (insn.rex & 0x08) != 0 && insn.hasModRm && (insn.modRm >> 6) == 3) {
                    int rField = ((insn.modRm >> 3) & 7) | ((insn.rex & 4) ? 8 : 0);
                    int rmField = (insn.modRm & 7) | ((insn.rex & 1) ? 8 : 0);
                    int src = (insn.opcode == 0x89) ? rField : rmField;
                    int dst = (insn.opcode == 0x89) ? rmField : rField;
                    if (cfgRegMask & (1u << src)) cfgRegMask |= static_cast<uint16_t>(1u << dst);
                    else cfgRegMask &= ~static_cast<uint16_t>(1u << dst);
                } else {
                    int disp = 0;
                    uint8_t imm = 0;
                    int baseReg = x64::MemBaseReg(insn);
                    bool matchesReg = (baseReg >= 0) && (cfgRegMask == 0 || (cfgRegMask & (1u << baseReg)));
                    if (matchesReg &&
                        (x64::DecodeCmpByteMemImm(cdb + pos, insn, 64, 512, disp, imm) ||
                         x64::DecodeTestByteMemImm(cdb + pos, insn, 64, 512, disp, imm))) {
                        return disp;
                    }
                    // Also handle `movzx r32, byte ptr [cfgReg + disp]` (0F B6) in CreateBubbleBorder fallback.
                    if (matchesReg && cornerRadiusRva == 0 && insn.map == 1 && insn.opcode == 0xB6 &&
                        insn.dispSize > 0 && insn.disp >= 64 && insn.disp < 512) {
                        return insn.disp;
                    }
                }
            }
            pos += insn.length;
        }
        return -1;
    };

    auto slots = ReadVtableSlots(img, scrollVtableRva, 128);
    int fallbackDisp = -1;
    for (uint32_t fnRva : slots) {
        uint32_t len = img.FunctionLen(fnRva, 64);
        if (len > 128) continue;

        auto firstHops = CollectDirectCalls(img, fnRva, 0, true);
        for (uint32_t createBorder : firstHops) {
            if (std::llabs(int64_t(createBorder) - fnRva) >= 0x10000) continue;
            uint32_t cbLen = img.FunctionLen(createBorder, 0);
            if (cbLen == 0 || cbLen > 256) continue;

            auto borderTargets = CollectDirectCalls(img, createBorder, 0, true);
            for (uint32_t tgt : borderTargets) {
                if (std::llabs(int64_t(tgt) - createBorder) >= 0x10000) continue;
                if (img.FunctionLen(tgt, 0) < 128) continue;
                if (menuConfigInstRva && !FunctionCallsTarget(img, tgt, menuConfigInstRva)) continue;

                // Prefer CreateDefaultBorder (which calls CornerRadiusForMenu).
                bool callsCornerRadius = cornerRadiusRva && FunctionCallsTarget(img, tgt, cornerRadiusRva);
                int disp = extractFromBorderFn(tgt);
                if (disp >= 0) {
                    if (callsCornerRadius || !cornerRadiusRva) return disp;
                    if (fallbackDisp < 0) fallbackDisp = disp;
                }
            }
        }
    }
    return fallbackDisp;
}

// MenuItemView::CalculatePreferredSize -> [GetDimensions ->] CalculateDimensions ->
// consecutive GetVerticalMargin calls and root-walk `mov reg, [reg + parent_menu_item_]`.
inline bool FindVerticalMarginAndParentOffset(
    const PeImage& img, uint32_t menuItemCalcPrefRva, uint32_t menuConfigInstRva,
    uint32_t& outGetVerticalMarginRva, int& outParentOffset) {
    auto scanRootWalk = [&](uint32_t fnRva) -> int {
        const uint8_t* fn = img.Ptr(fnRva);
        uint32_t limit = img.FunctionLen(fnRva, 2048);
        for (uint32_t pos = 0; pos < limit;) {
            x64::Insn insn;
            if (!x64::Decode(fn + pos, limit - pos, insn)) break;
            int disp = 0;
            if (x64::DecodeReg64MemOp(insn, 0x8B, -1, 512, 1200, disp) && (disp % 8) == 0) {
                int dstReg = ((insn.modRm >> 3) & 7) | ((insn.rex & 4) ? 8 : 0);
                int baseReg = x64::MemBaseReg(insn);
                if (dstReg == baseReg) return disp;
            }
            pos += insn.length;
        }
        return -1;
    };

    auto scanCalcDims = [&](uint32_t calcDims) -> bool {
        const uint8_t* fn = img.Ptr(calcDims);
        uint32_t limit = img.FunctionLen(calcDims, 2400);
        uint32_t prevTarget = 0;
        uint32_t prevPos = 0;
        int foundParent = -1;

        for (uint32_t pos = 0; pos < limit;) {
            x64::Insn insn;
            if (!x64::Decode(fn + pos, limit - pos, insn)) break;

            if (foundParent < 0) {
                int disp = 0;
                if (x64::DecodeReg64MemOp(insn, 0x8B, -1, 512, 1200, disp) && (disp % 8) == 0) {
                    int dstReg = ((insn.modRm >> 3) & 7) | ((insn.rex & 4) ? 8 : 0);
                    int baseReg = x64::MemBaseReg(insn);
                    if (dstReg == baseReg) foundParent = disp;
                }
            }

            if (const uint8_t* t = x64::DecodeCallRel32(fn + pos, insn)) {
                uint32_t tRva = img.ToRva(t);
                if (img.IsTextRva(tRva) && std::llabs(int64_t(tRva) - menuItemCalcPrefRva) <= 0x40000) {
                    if (tRva == prevTarget && (pos - prevPos) <= 96 &&
                        FunctionCallsTarget(img, tRva, menuConfigInstRva)) {
                        outGetVerticalMarginRva = tRva;
                        if (foundParent < 0) foundParent = scanRootWalk(tRva);
                        if (foundParent >= 0) outParentOffset = foundParent;
                        return true;
                    }
                    prevTarget = tRva;
                    prevPos = pos;
                }
            }
            pos += insn.length;
        }
        return false;
    };

    auto calls = CollectDirectCalls(img, menuItemCalcPrefRva, 0);
    // 1-hop: CalculatePreferredSize -> CalculateDimensions (when GetDimensions is inlined).
    for (uint32_t c : calls) {
        if (std::llabs(int64_t(c) - menuItemCalcPrefRva) <= 0x20000 &&
            img.FunctionLen(c, 0) >= 400 && scanCalcDims(c)) {
            return true;
        }
    }
    // 2-hop: CalculatePreferredSize -> GetDimensions -> CalculateDimensions (Chrome 159+).
    for (uint32_t c : calls) {
        uint32_t cLen = img.FunctionLen(c, 0);
        if (std::llabs(int64_t(c) - menuItemCalcPrefRva) <= 0x20000 &&
            cLen >= 32 && cLen < 800) {
            for (uint32_t c2 : CollectDirectCalls(img, c, 0)) {
                if (std::llabs(int64_t(c2) - menuItemCalcPrefRva) <= 0x20000 &&
                    img.FunctionLen(c2, 0) >= 400 && scanCalcDims(c2)) {
                    return true;
                }
            }
        }
    }
    return false;
}

// SubmenuView::UpdateMenuPartSizes calls MenuConfig::instance() and checks icons_in_label >= 3 times.
inline bool FindUpdateMenuPartSizesAndIconsInLabel(
    const PeImage& img, uint32_t submenuCalcPrefRva, uint32_t menuConfigInstRva,
    uint32_t& outUpdatePartSizesRva, int& outIconsInLabelOffset) {
    uint32_t winLo = submenuCalcPrefRva > 0x20000 ? submenuCalcPrefRva - 0x20000 : img.textVa;
    uint32_t winHi = submenuCalcPrefRva + 0x20000;

    uint32_t bestRva = 0;
    int bestOff = -1;
    int64_t bestDist = INT64_MAX;

    for (size_t i = 0; i < img.pdataCount; ++i) {
        uint32_t fnRva = img.pdata[i].BeginAddress;
        if (fnRva < winLo) continue;
        if (fnRva >= winHi) break;
        uint32_t len = img.pdata[i].EndAddress - fnRva;
        if (len < 150 || len > 4096) continue;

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
                if (x64::DecodeCmpByteMemImm(fn + pos, insn, 64, 512, disp, imm) ||
                    x64::DecodeTestByteMemImm(fn + pos, insn, 64, 512, disp, imm)) {
                    ++cmpCnt[disp];
                }
            }
            pos += insn.length;
        }
        if (!callsCfg) continue;
        for (int d = 64; d < 512; ++d) {
            if (cmpCnt[d] >= 3) {
                int64_t dist = std::llabs(int64_t(fnRva) - submenuCalcPrefRva);
                if (dist < bestDist) {
                    bestDist = dist;
                    bestRva = fnRva;
                    bestOff = d;
                }
                break;
            }
        }
    }
    if (bestRva) {
        outUpdatePartSizesRva = bestRva;
        outIconsInLabelOffset = bestOff;
        return true;
    }
    return false;
}

// Dynamically extracts the libc++ std::variant index byte offset (currently +0x20) from ui::ImageModel helpers.
inline int DetectImageModelVariantIndexOffset(const PeImage& img, const ResolvedTargets& out) {
    if (out.fnImageModelIsVectorIcon) {
        uint32_t rva = img.ToRva(static_cast<const uint8_t*>(out.fnImageModelIsVectorIcon));
        const uint8_t* fn = img.Ptr(rva);
        uint32_t limit = img.FunctionLen(rva, 64);
        for (uint32_t pos = 0; pos < limit;) {
            x64::Insn insn;
            if (!x64::Decode(fn + pos, limit - pos, insn)) break;
            int disp = 0;
            uint8_t imm = 0;
            if (x64::DecodeCmpByteMemImm(fn + pos, insn, 8, 128, disp, imm) && imm == 0) {
                return disp;
            }
            if (insn.map == 1 && insn.opcode == 0xB6 && x64::MemBaseReg(insn) >= 0 &&
                insn.dispSize > 0 && insn.disp >= 8 && insn.disp < 128) {
                return insn.disp;
            }
            if (insn.map == 0 && insn.opcode == 0xC3) break;
            pos += insn.length;
        }
    }
    if (out.fnImageModelIsEmpty) {
        uint32_t rva = img.ToRva(static_cast<const uint8_t*>(out.fnImageModelIsEmpty));
        const uint8_t* fn = img.Ptr(rva);
        uint32_t limit = img.FunctionLen(rva, 64);
        for (uint32_t pos = 0; pos < limit;) {
            x64::Insn insn;
            if (!x64::Decode(fn + pos, limit - pos, insn)) break;
            if (insn.map == 1 && insn.opcode == 0xB6 && x64::MemBaseReg(insn) >= 0 &&
                insn.dispSize > 0 && insn.disp >= 8 && insn.disp < 128) {
                return insn.disp;
            }
            if (insn.map == 0 && insn.opcode == 0xC3) break;
            pos += insn.length;
        }
    }
    return 0x20;  // Default fallback if ImageModel helpers were not resolved
}

// ui::SimpleMenuModel::GetIconAt: matches decoded empty ui::ImageModel libc++ std::variant init
// (`mov byte ptr [reg], 0` followed closely by `mov byte ptr [reg + variantIdxOff], -1`),
// supporting all x64 registers (including REX.B r8..r15) and non-adjacent instruction scheduling.
// Disambiguates GetIconAt from GetMinorIconAt via indirect calls/jmps (>= 2 for delegate_ check + variant copy).
inline uint32_t FindSimpleMenuModelGetIconAt(
    const PeImage& img, const RdataPtrIndex& rdataPtrIndex, int variantIdxOff) {
    struct Candidate {
        uint32_t rva;
        int indirectBranches;
    };
    std::vector<Candidate> cands;
    for (const auto& [rva, info] : rdataPtrIndex) {
        if (info.count < 10) continue;
        const auto* rf = img.FindFunction(rva);
        if (!rf || rf->BeginAddress != rva) continue;
        uint32_t len = rf->EndAddress - rf->BeginAddress;
        if (len < 64 || len > 512) continue;

        const uint8_t* fn = img.Ptr(rva);
        bool hasEmptyInit = false;
        int indirectCount = 0;
        int zeroStoreReg = -1;
        uint32_t zeroStorePos = 0;

        for (uint32_t pos = 0; pos < len;) {
            x64::Insn insn;
            if (!x64::Decode(fn + pos, len - pos, insn)) break;
            if (insn.map == 0 && insn.opcode == 0xC6 && insn.immSize == 1 &&
                ((insn.modRm >> 3) & 7) == 0) {
                int baseReg = x64::MemBaseReg(insn);
                uint8_t imm = fn[pos + insn.immOffset];
                if (baseReg >= 0) {
                    if (insn.dispSize == 0 && imm == 0x00) {
                        zeroStoreReg = baseReg;
                        zeroStorePos = pos;
                    } else if (zeroStoreReg == baseReg && pos - zeroStorePos <= 32 &&
                               insn.dispSize > 0 && insn.disp == variantIdxOff && imm == 0xFF) {
                        hasEmptyInit = true;
                    }
                }
            } else if (insn.map == 0 && insn.opcode == 0xFF && insn.hasModRm) {
                uint8_t reg = (insn.modRm >> 3) & 7;
                if (reg == 2 || reg == 4) ++indirectCount;
            }
            pos += insn.length;
        }
        if (!hasEmptyInit) continue;
        cands.push_back({rva, indirectCount});
    }
    if (cands.size() == 1) return cands[0].rva;

    uint32_t matched = 0;
    for (const auto& c : cands) {
        if (c.indirectBranches >= 2) {
            if (matched != 0) return 0;  // Ambiguous
            matched = c.rva;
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
        if (len < 24 || len > 256) continue;
        const uint8_t* fn = img.Ptr(fnRva);
        for (uint32_t pos = 0; pos < len;) {
            x64::Insn insn;
            if (!x64::Decode(fn + pos, len - pos, insn)) break;
            if (const uint8_t* lea = x64::DecodeLeaRip(fn + pos, insn)) {
                uint32_t rva = img.ToRva(lea);
                if (img.IsRdataRva(rva) && (rva % 8) == 0) {
                    auto ifaceSlots = ReadVtableSlots(img, rva, 4);
                    if (ifaceSlots.size() >= 2 && img.FunctionLen(ifaceSlots[1], 0) >= 200) {
                        auto candAppCalls = CollectDirectCalls(img, ifaceSlots[1], 0);
                        if (!candAppCalls.empty()) {
                            auto baseCalls = CollectDirectCalls(img, candAppCalls[0], 0);
                            for (size_t i = 0; i + 3 < baseCalls.size(); ++i) {
                                if (baseCalls[i] == baseCalls[i + 2] && baseCalls[i] != baseCalls[i + 1]) {
                                    appActionChangedRva = ifaceSlots[1];
                                    out.fnImageModelIsEmpty = img.MutPtr(baseCalls[i + 1]);
                                    out.fnMenuItemSetIcon = img.MutPtr(baseCalls[i + 3]);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if (appActionChangedRva) break;
            pos += insn.length;
        }
        if (appActionChangedRva) break;
    }
    if (!appActionChangedRva || !out.fnMenuItemSetIcon) return;

    uint32_t setIconRva = img.ToRva(static_cast<const uint8_t*>(out.fnMenuItemSetIcon));

    // Surrounding SetIcon: StandardizeMenuIcon (preceding call) and ImageModel::~ImageModel
    // (next call along control flow after SetIcon, following any tail-merged unconditional jmp).
    const uint8_t* appFn = img.Ptr(appActionChangedRva);
    uint32_t appLimit = img.FunctionLen(appActionChangedRva, 2048);
    uint32_t prevCallRva = 0;
    for (uint32_t pos = 0; pos < appLimit;) {
        if (pos + 1 < appLimit && appFn[pos] == 0xCC && appFn[pos + 1] == 0xCC) break;
        x64::Insn insn;
        if (!x64::Decode(appFn + pos, appLimit - pos, insn)) break;
        if (const uint8_t* t = x64::DecodeCallRel32(appFn + pos, insn)) {
            uint32_t tRva = img.ToRva(t);
            if (tRva == setIconRva && prevCallRva != 0) {
                uint32_t dtorRva = 0;
                uint32_t cur = pos + insn.length;
                for (int step = 0; step < 8 && cur < appLimit; ++step) {
                    x64::Insn nextInsn;
                    if (!x64::Decode(appFn + cur, appLimit - cur, nextInsn)) break;
                    if (nextInsn.map == 0 && nextInsn.opcode == 0xEB && nextInsn.length == 2) {
                        int32_t nextCur = static_cast<int32_t>(cur + 2) + static_cast<int8_t>(appFn[cur + 1]);
                        if (nextCur < 0 || static_cast<uint32_t>(nextCur) >= appLimit) break;
                        cur = static_cast<uint32_t>(nextCur);
                        continue;
                    }
                    if (const uint8_t* jt = x64::DecodeJmpRel32(appFn + cur, nextInsn)) {
                        uint32_t jRva = img.ToRva(jt);
                        if (jRva < appActionChangedRva || jRva >= appActionChangedRva + appLimit) break;
                        cur = jRva - appActionChangedRva;
                        continue;
                    }
                    if (const uint8_t* ct = x64::DecodeCallRel32(appFn + cur, nextInsn)) {
                        uint32_t cRva = img.ToRva(ct);
                        if (img.IsTextRva(cRva) && img.FunctionLen(cRva, 0) >= 64) {
                            dtorRva = cRva;
                        }
                        break;
                    }
                    if (nextInsn.map == 0 && nextInsn.opcode == 0xC3) break;
                    cur += nextInsn.length;
                }

                if (dtorRva) {
                    out.fnImageModelDtor = img.MutPtr(dtorRva);
                    // Stop at ret (0xC3) to skip trailing __security_check_cookie.
                    uint32_t firstCall = 0;
                    uint32_t lastCallBeforeRet = 0;
                    const uint8_t* fn = img.Ptr(prevCallRva);
                    uint32_t limit = img.FunctionLen(prevCallRva, 1024);
                    for (uint32_t spos = 0; spos < limit;) {
                        x64::Insn sinsn;
                        if (!x64::Decode(fn + spos, limit - spos, sinsn)) break;
                        if (sinsn.map == 0 && sinsn.opcode == 0xC3) break;
                        if (const uint8_t* st = x64::DecodeCallRel32(fn + spos, sinsn)) {
                            uint32_t stRva = img.ToRva(st);
                            if (img.IsTextRva(stRva)) {
                                if (!firstCall) firstCall = stRva;
                                lastCallBeforeRet = stRva;
                            }
                        }
                        spos += sinsn.length;
                    }
                    if (firstCall && lastCallBeforeRet && firstCall != lastCallBeforeRet) {
                        out.fnImageModelIsVectorIcon = img.MutPtr(firstCall);
                        out.fnImageModelCopyCtor = img.MutPtr(lastCallBeforeRet);
                    }
                    break;
                }
            }
            if (img.IsTextRva(tRva)) prevCallRva = tRva;
        }
        pos += insn.length;
    }
}

// Extracts card layout field offsets from ActionAppMenu::ConfigureMenuItem:
// optional<int> inset (+4 has_value), bool cardFlag (=1), optional<ColorId> selectedBg (+4 has_value).
inline void ResolveCardOffsetsFromConfigure(
    const PeImage& img, uint32_t configureRva, ResolvedTargets& out) {
    const uint8_t* fn = img.Ptr(configureRva);
    uint32_t limit = img.FunctionLen(configureRva, 2048);
    int lastQwordDisp[16];
    std::fill_n(lastQwordDisp, 16, -1);
    int itemReg = -1;

    for (uint32_t pos = 0; pos < limit;) {
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;

        if (itemReg < 0) {
            int qDisp = 0;
            if (x64::DecodeMovQwordMemReg(insn, 512, 4096, qDisp)) {
                int r = x64::MemBaseReg(insn);
                if (r >= 0) lastQwordDisp[r] = qDisp;
            }
            int bDisp = 0;
            uint8_t imm = 0;
            if (x64::DecodeByteMemImm(fn + pos, insn, 0xC6, 0, 512, 4096, bDisp, imm) &&
                imm == 1) {
                int r = x64::MemBaseReg(insn);
                if (r >= 0) {
                    itemReg = r;
                    out.cardFlagOffset = bDisp;
                    if (lastQwordDisp[r] >= 512 && lastQwordDisp[r] < bDisp &&
                        bDisp - lastQwordDisp[r] <= 32) {
                        out.cardInsetHasValOffset = lastQwordDisp[r] + 4;
                    }
                }
            }
        } else {
            int r = x64::MemBaseReg(insn);
            if (r == itemReg) {
                int qDisp = 0;
                if (x64::DecodeMovQwordMemReg(
                        insn, out.cardFlagOffset + 1, out.cardFlagOffset + 64, qDisp)) {
                    out.selectedBgHasValOffset = qDisp + 4;
                    break;
                }
                int bDisp = 0;
                uint8_t imm = 0;
                if (x64::DecodeByteMemImm(
                        fn + pos, insn, 0xC6, 0,
                        out.cardFlagOffset + 1, out.cardFlagOffset + 64, bDisp, imm) &&
                    imm == 1) {
                    out.selectedBgHasValOffset = bDisp;
                    break;
                }
            }
        }
        pos += insn.length;
    }
}

// Extracts BaseAction::children_ (data/count), GetActionItem() vtable slot, and ActionItem::GetVisible()
// structurally from ActionAppMenu::PopulateMenu.
inline void ResolveActionChildrenAndVisible(
    const PeImage& img, uint32_t populateMenuRva, ResolvedTargets& out) {
    const uint8_t* fn = img.Ptr(populateMenuRva);
    uint32_t limit = img.FunctionLen(populateMenuRva, 2048);

    // Arg3 (r8 = reg 8) is BaseAction* action; track register-to-register copies of r8.
    uint16_t actionRegMask = (1u << 8);
    std::vector<int> candidateDisps;
    const uint32_t scanLimit = std::min<uint32_t>(limit, 256);
    for (uint32_t pos = 0; pos < scanLimit;) {
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;
        if (x64::DecodeCallRel32(fn + pos, insn) ||
            (insn.map == 0 && insn.opcode == 0xFF && insn.hasModRm && ((insn.modRm >> 3) & 7) == 2)) {
            actionRegMask &= ~static_cast<uint16_t>(0x0F07u);  // Win64 call clobbers volatile regs
        } else if (insn.map == 0 && (insn.opcode == 0x89 || insn.opcode == 0x8B) &&
            (insn.rex & 0x08) != 0 && insn.hasModRm && (insn.modRm >> 6) == 3) {
            int rField = ((insn.modRm >> 3) & 7) | ((insn.rex & 4) ? 8 : 0);
            int rmField = (insn.modRm & 7) | ((insn.rex & 1) ? 8 : 0);
            int src = (insn.opcode == 0x89) ? rField : rmField;
            int dst = (insn.opcode == 0x89) ? rmField : rField;
            if (actionRegMask & (1u << src)) actionRegMask |= static_cast<uint16_t>(1u << dst);
            else actionRegMask &= ~static_cast<uint16_t>(1u << dst);
        } else {
            int disp = 0;
            if (x64::DecodeReg64MemOp(insn, 0x8B, -1, 32, 256, disp) ||
                x64::DecodeReg64MemOp(insn, 0x8D, -1, 32, 256, disp)) {
                int baseReg = x64::MemBaseReg(insn);
                if (baseReg >= 0 && (actionRegMask & (1u << baseReg)) && (disp % 8) == 0) {
                    if (std::find(candidateDisps.begin(), candidateDisps.end(), disp) ==
                        candidateDisps.end()) {
                        candidateDisps.push_back(disp);
                    }
                    // Look for adjacent pair (data = d, count = d + 8) in any order.
                    for (int prev : candidateDisps) {
                        if (prev + 8 == disp) {
                            out.actionChildrenDataOffset = prev;
                            out.actionChildrenCountOffset = disp;
                            break;
                        }
                        if (disp + 8 == prev) {
                            out.actionChildrenDataOffset = disp;
                            out.actionChildrenCountOffset = prev;
                            break;
                        }
                    }
                    if (out.actionChildrenDataOffset >= 0) break;
                }
            }
        }
        pos += insn.length;
    }

    // Pattern in PopulateMenu loop:
    //   mov rax, [vtbl + slotOff]; ...; call [__guard_dispatch_icall_fptr] (or call [rax+slotOff]);
    //   mov rcx, rax; call ActionItem::GetVisible() (tiny getter, len <= 48).
    int lastVtblDisp = -1;
    uint32_t lastIndirectCallPos = 0;
    int indirectCallVtblDisp = -1;
    for (uint32_t pos = 0; pos < limit;) {
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;
        if (insn.map == 0 && insn.opcode == 0xFF && insn.hasModRm &&
            ((insn.modRm >> 3) & 7) == 2) {
            lastIndirectCallPos = pos;
            if (!insn.isRipRelative && insn.dispSize > 0 && insn.disp >= 8 && insn.disp <= 128 &&
                (insn.disp % 8) == 0) {
                indirectCallVtblDisp = insn.disp;
            } else {
                indirectCallVtblDisp = lastVtblDisp;
            }
        } else if (lastIndirectCallPos != 0 && pos - lastIndirectCallPos <= 32) {
            if (const uint8_t* t = x64::DecodeCallRel32(fn + pos, insn)) {
                uint32_t tRva = img.ToRva(t);
                if (img.IsTextRva(tRva) && img.FunctionLen(tRva, 0) <= 48) {
                    out.fnActionItemGetVisible = img.MutPtr(tRva);
                    if (indirectCallVtblDisp >= 8) {
                        out.actionGetItemVtableOff = indirectCallVtblDisp;
                    }
                    break;
                }
            }
        } else {
            int disp = 0;
            if (x64::DecodeReg64MemOp(insn, 0x8B, -1, 8, 128, disp) && (disp % 8) == 0) {
                lastVtblDisp = disp;
            }
        }
        pos += insn.length;
    }
}

// Helper: checks if fnRva looks like MenuItemView::AppendTitle (passes kEmptyMenuItemCommand = -2
// or calls ImageModel::~ImageModel).
inline bool LooksLikeAppendTitle(const PeImage& img, uint32_t fnRva, uint32_t imageModelDtorRva) {
    uint32_t len = img.FunctionLen(fnRva, 0);
    if (len < 48 || len > 512) return false;
    const uint8_t* fn = img.Ptr(fnRva);
    bool loadsMinus2 = false;
    bool callsDtor = false;
    for (uint32_t pos = 0; pos < len;) {
        x64::Insn insn;
        if (!x64::Decode(fn + pos, len - pos, insn)) break;
        if (insn.map == 0 && insn.opcode >= 0xB8 && insn.opcode <= 0xBF && insn.immSize == 4) {
            uint32_t imm = 0;
            std::memcpy(&imm, fn + pos + insn.immOffset, 4);
            if (imm == 0xFFFFFFFEu) loadsMinus2 = true;  // kEmptyMenuItemCommand = -2
        } else if (imageModelDtorRva) {
            if (const uint8_t* t = x64::DecodeCallRel32(fn + pos, insn)) {
                if (img.ToRva(t) == imageModelDtorRva) callsDtor = true;
            }
        }
        pos += insn.length;
    }
    return loadsMinus2 || callsDtor;
}

// Resolves Chrome 158+ ActionAppMenu (App Menu Glow Up) entry points and helpers.
inline void ResolveGlowUpTargets(
    const PeImage& img,
    const ViewClassInfo& blockInfo,
    const ViewClassInfo& footerInfo,
    uint32_t menuAreaAnchorRva,
    ResolvedTargets& out) {
    auto findSoleCaller = [&](const std::vector<uint32_t>& ctors) -> uint32_t {
        for (uint32_t fn : ctors) {
            uint32_t lo = fn > 0x80000 ? fn - 0x80000 : img.textVa;
            uint32_t hi = fn + 0x80000;
            auto callers = FindCallersInWindow(img, fn, lo, hi, false);
            if (callers.empty()) {
                callers = FindCallersInWindow(img, fn, img.textVa, img.textVa + img.textSize, false);
            }
            if (callers.size() == 1 && img.FunctionLen(callers[0], 0) >= 150) {
                return callers[0];
            }
        }
        return 0;
    };

    // PopulateBlockSection is the sole caller of AppMenuBlockView ctor;
    // PopulateFooter is the sole caller of AppMenuFooterView ctor.
    uint32_t popBlock = findSoleCaller(blockInfo.ctorOrDtorRvas);
    uint32_t popFooter = findSoleCaller(footerInfo.ctorOrDtorRvas);
    if (!popBlock || !popFooter) return;

    out.fnPopulateBlockSection = img.MutPtr(popBlock);
    out.fnPopulateFooter = img.MutPtr(popFooter);

    // PopulateMenu calls both PopulateBlockSection and PopulateFooter.
    uint32_t lo = popBlock > 0x40000 ? popBlock - 0x40000 : img.textVa;
    uint32_t hi = popBlock + 0x40000;
    auto blockCallers = FindCallersInWindow(img, popBlock, lo, hi, false);
    uint32_t popMenu = 0;
    for (uint32_t c : blockCallers) {
        if (FunctionCallsTarget(img, c, popFooter)) {
            popMenu = c;
            break;
        }
    }
    if (!popMenu) return;
    out.fnPopulateMenu = img.MutPtr(popMenu);

    auto menuCalls = CollectDirectCalls(img, popMenu, 0);
    uint32_t popDivider = 0;
    uint32_t popHeader = 0;
    uint32_t popHeaderFallback = 0;
    uint32_t actionAppendItem = 0;
    uint32_t configureItem = 0;
    uint32_t imageModelDtorRva =
        out.fnImageModelDtor ? img.ToRva(static_cast<const uint8_t*>(out.fnImageModelDtor)) : 0;

    // Collect short MenuItemView helpers called by PopulateFooter (e.g. SetIsPinned) for fallback exclusion.
    std::vector<uint32_t> footerShortMenuCalls;
    for (uint32_t c : CollectDirectCalls(img, popFooter, 0)) {
        if (std::llabs(int64_t(c) - menuAreaAnchorRva) <= 0x40000 && img.FunctionLen(c, 0) < 96) {
            footerShortMenuCalls.push_back(c);
        }
    }

    for (size_t i = 0; i < menuCalls.size(); ++i) {
        uint32_t c = menuCalls[i];
        if (c == popMenu || c == popBlock || c == popFooter) continue;
        if (std::llabs(int64_t(c) - popMenu) > 0x40000) continue;
        uint32_t cLen = img.FunctionLen(c, 0);

        if (!popDivider && cLen >= 24 && cLen <= 320) {
            for (uint32_t dc : CollectDirectCalls(img, c, 0)) {
                if (std::llabs(int64_t(dc) - menuAreaAnchorRva) <= 0x40000) {
                    popDivider = c;
                    out.fnAppendSeparator = img.MutPtr(dc);
                    break;
                }
            }
            if (popDivider) continue;
        }

        if (!configureItem && cLen >= 150 && cLen <= 2048) {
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

        if (!popHeader && cLen >= 200 && cLen <= 2500) {
            auto hCalls = CollectDirectCalls(img, c, 0);
            bool callsAppendTitle = false;
            bool callsMenuArea = false;
            bool callsFooterShort = false;
            for (uint32_t hc : hCalls) {
                if (std::llabs(int64_t(hc) - menuAreaAnchorRva) <= 0x40000) {
                    callsMenuArea = true;
                    if (LooksLikeAppendTitle(img, hc, imageModelDtorRva)) {
                        callsAppendTitle = true;
                    }
                    if (std::find(footerShortMenuCalls.begin(), footerShortMenuCalls.end(), hc) !=
                        footerShortMenuCalls.end()) {
                        callsFooterShort = true;
                    }
                }
            }
            if (callsAppendTitle) {
                popHeader = c;
                continue;
            }
            if (!popHeaderFallback && callsMenuArea && !callsFooterShort) {
                popHeaderFallback = c;
            }
        }
    }
    if (!popHeader) popHeader = popHeaderFallback;

    // ActionAppMenu::AppendMenuItem is shared by PopulateMenu and UpdateMenuItem (the other caller of ConfigureMenuItem).
    if (configureItem) {
        out.fnConfigureMenuItem = img.MutPtr(configureItem);
        ResolveCardOffsetsFromConfigure(img, configureItem, out);

        auto cfgCallers = FindCallersInWindow(
            img, configureItem, popMenu > 0x40000 ? popMenu - 0x40000 : img.textVa, popMenu + 0x40000, false);
        uint32_t updateItem = 0;
        for (uint32_t cc : cfgCallers) {
            if (cc != popMenu) {
                updateItem = cc;
                break;
            }
        }
        if (updateItem) {
            auto updCalls = CollectDirectCalls(img, updateItem, 0);
            for (uint32_t mc : menuCalls) {
                if (mc != popMenu && mc != configureItem &&
                    std::llabs(int64_t(mc) - popMenu) <= 0x40000 &&
                    img.FunctionLen(mc, 0) >= 300 &&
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
    ResolveActionChildrenAndVisible(img, popMenu, out);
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

    std::vector<uint32_t> allStrRvas;
    std::vector<size_t> strClassIdx;
    for (size_t i = 0; i < kNumClasses; ++i) {
        for (uint32_t rva : detail::FindAllExactRdataStrings(img, classNames[i])) {
            allStrRvas.push_back(rva);
            strClassIdx.push_back(i);
        }
    }
    auto rdataPtrIndex = detail::BuildRdataPtrIndex(img);
    auto flatStrXrefs = detail::FindLeaXrefsBatch(img, allStrRvas);
    std::vector<std::vector<uint32_t>> strXrefs(kNumClasses);
    for (size_t k = 0; k < flatStrXrefs.size(); ++k) {
        auto& dst = strXrefs[strClassIdx[k]];
        dst.insert(dst.end(), flatStrXrefs[k].begin(), flatStrXrefs[k].end());
    }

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

    // Resolve AppMenuItemView + ui::ImageModel helpers early so downstream locators can reuse
    // the dynamically detected ImageModel variant tag offset and ~ImageModel address.
    if (cls[6].primaryVtableRva) {
        out.vtableAppMenuItem = img.MutPtr(cls[6].primaryVtableRva);
        detail::ResolveImageModelAndSetIcon(img, cls[6].primaryVtableRva, out);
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
        uint32_t cornerRadiusRva = 0;
        if (menuConfigInstRva) {
            cornerRadiusRva = detail::FindCornerRadiusForMenu(
                img, cls[1].primaryVtableRva, menuConfigInstRva);
            if (cornerRadiusRva) out.fnCornerRadiusForMenu = img.MutPtr(cornerRadiusRva);
        }
        out.useOuterBorderOffset = detail::ResolveUseOuterBorderFromScrollVtable(
            img, cls[1].primaryVtableRva, menuConfigInstRva, cornerRadiusRva);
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

    int variantIdxOff = detail::DetectImageModelVariantIndexOffset(img, out);
    if (uint32_t iconAtRva = detail::FindSimpleMenuModelGetIconAt(img, rdataPtrIndex, variantIdxOff)) {
        out.fnSimpleMenuGetIconAt = img.MutPtr(iconAtRva);
    }

    if (sepCalcPrefRva) {
        detail::ResolveGlowUpTargets(img, cls[4], cls[5], sepCalcPrefRva, out);
    }

    return out.fnMenuConfigInstance != nullptr || out.fnGetVerticalMargin != nullptr ||
           out.fnCornerRadiusForMenu != nullptr;
}

}  // namespace chrome_loc
