#pragma once
// Zero-PDB offline target locator for chrome.dll.
// Uses Chromium Views ClassMetaData strings in .rdata, PE .pdata function bounds,
// vtable walks, and call-graph analysis to resolve target functions and field offsets.

#if defined(_WIN32)
#include <windows.h>
#endif

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unordered_map>
#include <vector>

#include "locator_tuning.hpp"
#include "x64_disasm.hpp"

namespace chrome_loc {

enum class ViewClass : size_t {
    kMenuSeparator = 0,
    kMenuScrollViewContainer,
    kSubmenuView,
    kMenuItemView,
    kAppMenuBlockView,
    kAppMenuFooterView,
    kAppMenuItemView,
    kCount,
};

constexpr size_t kNumViewClasses = static_cast<size_t>(ViewClass::kCount);

inline constexpr const char* kViewClassNames[kNumViewClasses] = {
    "MenuSeparator",
    "MenuScrollViewContainer",
    "SubmenuView",
    "MenuItemView",
    "AppMenuBlockView",
    "AppMenuFooterView",
    "AppMenuItemView",
};

struct ResolvedTargets {
    void* fnMenuConfigInstance = nullptr;
    void* fnCornerRadiusForMenu = nullptr;
    void* fnSeparatorCalcPrefSize = nullptr;
    void* fnGetVerticalMargin = nullptr;
    void* fnUpdateMenuPartSizes = nullptr;
    void* fnSimpleMenuGetIconAt = nullptr;

    void* fnMenuItemSetIcon = nullptr;
    void* fnImageModelIsEmpty = nullptr;
    void* fnImageModelIsVectorIcon = nullptr;
    void* fnImageModelCopyCtor = nullptr;
    void* fnImageModelDtor = nullptr;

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

    int iconsInLabelOffset = -1;
    int useOuterBorderOffset = -1;
    int parentMenuItemOffset = -1;
    int cardFlagOffset = -1;
    int cardInsetHasValOffset = -1;
    int selectedBgHasValOffset = -1;
    int actionChildrenDataOffset = -1;
    int actionChildrenCountOffset = -1;
    int actionGetItemVtableOff = -1;
};

struct ClassDiagnostics {
    const char* name = nullptr;
    uint32_t firstStrRva = 0;
    size_t strXrefCount = 0;
    uint32_t metaVtableRva = 0;
    size_t ctorCount = 0;
    uint32_t primaryVtableRva = 0;
};

struct LocateDiagnostics {
    ClassDiagnostics classes[kNumViewClasses] = {};
    size_t calcPrefSlot = 0;
    int variantIdxOff = -1;
};

// Read-only PE view supporting both live loaded modules and offline mapped buffers.
class PeImage {
public:
    const uint8_t* base = nullptr;
    uint32_t textVa = 0, textSize = 0;
    uint32_t rdataVa = 0, rdataSize = 0;
    const IMAGE_RUNTIME_FUNCTION_ENTRY* pdata = nullptr;
    size_t pdataCount = 0;
    uint64_t pointerBase = 0;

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

struct TextWindow {
    uint32_t lo;
    uint32_t hi;
};

inline TextWindow Window(const PeImage& img, uint32_t center, uint32_t radius) {
    uint32_t textEnd = img.textVa + img.textSize;
    uint32_t lo = (center > img.textVa + radius) ? (center - radius) : img.textVa;
    uint32_t hi = (textEnd > radius && center < textEnd - radius) ? (center + radius) : textEnd;
    return {lo, hi};
}

inline bool IsNear(uint32_t a, uint32_t b, uint32_t radius) {
    return std::llabs(int64_t(a) - int64_t(b)) <= int64_t(radius);
}

template <typename Fn>
inline void ForEachInsn(
    const PeImage& img, uint32_t fnRva, uint32_t limit, Fn&& visitor, bool stopAtRet = false) {
    if (!img.IsTextRva(fnRva) || limit == 0) return;
    const uint8_t* fn = img.Ptr(fnRva);
    for (uint32_t pos = 0; pos < limit;) {
        if (pos + 1 < limit && fn[pos] == 0xCC && fn[pos + 1] == 0xCC) break;
        x64::Insn insn;
        if (!x64::Decode(fn + pos, limit - pos, insn)) break;
        if (stopAtRet && insn.map == 0 && insn.opcode == 0xC3) break;
        if (!visitor(pos, fn + pos, insn)) break;
        pos += insn.length;
    }
}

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

inline std::vector<std::vector<uint32_t>> FindLeaXrefsBatch(
    const PeImage& img, const std::vector<uint32_t>& targetRvas) {
    std::vector<std::vector<uint32_t>> results(targetRvas.size());
    std::unordered_map<uint32_t, size_t> targetMap;
    targetMap.reserve(targetRvas.size() * 2 + 1);
    for (size_t i = 0; i < targetRvas.size(); ++i) {
        if (targetRvas[i] != 0) targetMap[targetRvas[i]] = i;
    }
    if (targetMap.empty()) return results;

    constexpr size_t kFastArrayCap = 32;
    uint32_t activeRvas[kFastArrayCap] = {};
    size_t activeIdx[kFastArrayCap] = {};
    size_t activeCount = 0;
    const bool useFastArray = targetMap.size() <= kFastArrayCap;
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
    const PeImage& img, uint32_t targetRva, TextWindow win, bool includeJmp = true) {
    std::vector<uint32_t> callers;
    if (!targetRva) return callers;
    uint32_t winLo = std::max(win.lo, img.textVa);
    uint32_t winHi = std::min(win.hi, img.textVa + img.textSize);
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
    ForEachInsn(img, fnRva, limit, [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
        const uint8_t* t = x64::DecodeCallRel32(p, insn);
        if (!t && includeTailJmp) {
            if (const uint8_t* jt = x64::DecodeJmpRel32(p, insn)) {
                uint32_t jRva = img.ToRva(jt);
                if (jRva < fnRva || jRva >= fnRva + limit) t = jt;
            }
        }
        if (t) {
            uint32_t tRva = img.ToRva(t);
            if (img.IsTextRva(tRva)) calls.push_back(tRva);
        }
        return true;
    });
    return calls;
}

inline bool FunctionCallsTarget(
    const PeImage& img, uint32_t fnRva, uint32_t targetRva, uint32_t maxBytes = 0) {
    if (!fnRva || !targetRva) return false;
    auto calls = CollectDirectCalls(img, fnRva, maxBytes);
    return std::find(calls.begin(), calls.end(), targetRva) != calls.end();
}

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

struct ViewClassInfo {
    uint32_t primaryVtableRva = 0;
    std::vector<uint32_t> ctorOrDtorRvas;
};

// "ClassName" -> MetaData_ctor -> GetClassMetaData() (slot 1 of MetaDataProvider vtable).
inline uint32_t TraceToMetaVtable(
    const PeImage& img, const RdataPtrIndex& rdataPtrIndex,
    const std::vector<uint32_t>& stringXrefs) {
    for (uint32_t xref : stringXrefs) {
        const auto* rf = img.FindFunction(xref);
        if (!rf) continue;
        std::vector<uint32_t> frontier = {rf->BeginAddress};
        std::vector<uint32_t> visited = frontier;

        for (int depth = 0; depth <= tuning::kMetaTraceMaxDepth; ++depth) {
            for (uint32_t fn : frontier) {
                auto it = rdataPtrIndex.find(fn);
                if (it != rdataPtrIndex.end() && it->second.count == 1 &&
                    it->second.firstRdataRva >= img.rdataVa + 8) {
                    return it->second.firstRdataRva - 8;
                }
            }
            std::vector<uint32_t> next;
            for (uint32_t fn : frontier) {
                auto callers = FindCallersInWindow(
                    img, fn, Window(img, fn, tuning::kMetaCallerRadius), true);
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
    uint32_t lastRdataRva = 0;
    uint32_t result = 0;

    ForEachInsn(img, fnRva, limit, [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
        if (const uint8_t* leaTarget = x64::DecodeLeaRip(p, insn)) {
            uint32_t rva = img.ToRva(leaTarget);
            if (img.IsRdataRva(rva) && (rva % 8) == 0) {
                uint64_t slot0 = 0;
                std::memcpy(&slot0, img.Ptr(rva), 8);
                uint32_t slot0Rva = 0;
                if (img.PtrToTextRva(slot0, slot0Rva)) lastRdataRva = rva;
            }
        } else if (lastRdataRva != 0 && insn.map == 0 && insn.opcode == 0x89 &&
                   (insn.rex & 0x08) != 0 && insn.hasModRm &&
                   (insn.modRm >> 6) == 0 && !insn.isRipRelative) {
            result = lastRdataRva;
            return false;
        }
        return true;
    });
    return result;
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

inline bool FindSeparatorCalcPrefAndMenuConfig(
    const PeImage& img, uint32_t sepVtableRva,
    uint32_t& outCalcPrefRva, size_t& outCalcPrefSlot, uint32_t& outMenuConfigInstRva) {
    auto slots = ReadVtableSlots(img, sepVtableRva, 128);
    for (size_t s = 0; s < slots.size(); ++s) {
        uint32_t fnRva = slots[s];
        uint32_t len = img.FunctionLen(fnRva, 0);
        if (!tuning::kSepCalcPrefLen.ContainsInclusive(len)) continue;

        bool storesWidth = false;
        uint32_t firstCall = 0;
        ForEachInsn(img, fnRva, len, [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
            if (!firstCall) {
                if (const uint8_t* t = x64::DecodeCallRel32(p, insn)) {
                    uint32_t tRva = img.ToRva(t);
                    if (img.IsTextRva(tRva)) firstCall = tRva;
                }
            }
            if (insn.map == 0 && insn.opcode == 0xC7 && insn.immSize == 4 &&
                ((insn.modRm >> 3) & 7) == 0) {
                uint32_t imm = 0;
                std::memcpy(&imm, p + insn.immOffset, 4);
                if (imm == tuning::kMenuSeparatorWidthPx) storesWidth = true;
            }
            return true;
        });
        if (storesWidth && firstCall != 0) {
            outCalcPrefRva = fnRva;
            outCalcPrefSlot = s;
            outMenuConfigInstRva = firstCall;
            return true;
        }
    }
    return false;
}

inline uint32_t FindCornerRadiusForMenu(
    const PeImage& img, uint32_t scrollVtableRva, uint32_t menuConfigInstRva) {
    auto slots = ReadVtableSlots(img, scrollVtableRva, 128);
    uint32_t bestRva = 0;
    int64_t bestDist = int64_t(tuning::kCornerRadiusMaxDist) + 1;
    for (uint32_t fnRva : slots) {
        auto calls = CollectDirectCalls(img, fnRva, 0);
        for (size_t i = 0; i < calls.size(); ++i) {
            if (calls[i] != menuConfigInstRva) continue;
            for (size_t j = i + 1; j < calls.size() && j <= i + 4; ++j) {
                int64_t dist = std::llabs(int64_t(calls[j]) - int64_t(menuConfigInstRva));
                if (calls[j] != menuConfigInstRva && dist <= int64_t(tuning::kCornerRadiusMaxDist) &&
                    dist < bestDist) {
                    if (tuning::kCornerRadiusLen.ContainsInclusive(img.FunctionLen(calls[j], 0))) {
                        bestDist = dist;
                        bestRva = calls[j];
                    }
                }
            }
        }
    }
    return bestRva;
}

inline int ResolveUseOuterBorderFromScrollVtable(
    const PeImage& img, uint32_t scrollVtableRva, uint32_t menuConfigInstRva, uint32_t cornerRadiusRva) {
    auto extractFromBorderFn = [&](uint32_t cdbRva) -> int {
        uint32_t cdbLen = img.FunctionLen(cdbRva, 0);
        if (cdbLen < tuning::kCreateDefaultBorderMinLen) return -1;
        bool seenMenuConfig = false;
        x64::RegTracker cfgRegs;
        int foundDisp = -1;

        ForEachInsn(img, cdbRva, cdbLen, [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
            if (const uint8_t* t = x64::DecodeCallRel32(p, insn)) {
                if (img.ToRva(t) == menuConfigInstRva) {
                    seenMenuConfig = true;
                    cfgRegs.Reset(1u << 0);  // rax holds MenuConfig*
                } else {
                    cfgRegs.OnCall();
                }
                return true;
            }
            if (seenMenuConfig) {
                int baseReg = x64::MemBaseReg(insn);
                bool matchesReg = (baseReg >= 0) && (cfgRegs.Empty() || cfgRegs.Contains(baseReg));
                int disp = 0;
                uint8_t imm = 0;
                if (matchesReg &&
                    (x64::DecodeCmpByteMemImm(
                         p, insn, tuning::kMenuConfigBoolOff.lo, tuning::kMenuConfigBoolOff.hi, disp, imm) ||
                     x64::DecodeTestByteMemImm(
                         p, insn, tuning::kMenuConfigBoolOff.lo, tuning::kMenuConfigBoolOff.hi, disp, imm))) {
                    foundDisp = disp;
                    return false;
                }
                if (matchesReg && cornerRadiusRva == 0 && insn.map == 1 && insn.opcode == 0xB6 &&
                    insn.dispSize > 0 && tuning::kMenuConfigBoolOff.Contains(insn.disp)) {
                    foundDisp = insn.disp;
                    return false;
                }
                cfgRegs.Step(p, insn);
            }
            return true;
        });
        return foundDisp;
    };

    auto slots = ReadVtableSlots(img, scrollVtableRva, 128);
    int fallbackDisp = -1;
    for (uint32_t fnRva : slots) {
        if (img.FunctionLen(fnRva, 64) > tuning::kScrollSlotMaxLen) continue;
        for (uint32_t createBorder : CollectDirectCalls(img, fnRva, 0, true)) {
            if (!IsNear(createBorder, fnRva, tuning::kScrollBorderRadius)) continue;
            uint32_t cbLen = img.FunctionLen(createBorder, 0);
            if (cbLen == 0 || cbLen > tuning::kCreateBorderMaxLen) continue;

            for (uint32_t tgt : CollectDirectCalls(img, createBorder, 0, true)) {
                if (!IsNear(tgt, createBorder, tuning::kScrollBorderRadius)) continue;
                if (img.FunctionLen(tgt, 0) < tuning::kCreateDefaultBorderMinLen) continue;
                if (menuConfigInstRva && !FunctionCallsTarget(img, tgt, menuConfigInstRva)) continue;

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

inline bool FindVerticalMarginAndParentOffset(
    const PeImage& img, uint32_t menuItemCalcPrefRva, uint32_t menuConfigInstRva,
    uint32_t& outGetVerticalMarginRva, int& outParentOffset) {
    auto scanRootWalk = [&](uint32_t fnRva) -> int {
        int found = -1;
        ForEachInsn(img, fnRva, img.FunctionLen(fnRva, 2048),
                    [&](uint32_t, const uint8_t*, const x64::Insn& insn) {
                        int disp = 0;
                        if (x64::DecodeReg64MemOp(
                                insn, 0x8B, -1,
                                tuning::kMenuItemParentOff.lo, tuning::kMenuItemParentOff.hi, disp) &&
                            (disp % 8) == 0 && x64::RegField(insn) == x64::MemBaseReg(insn)) {
                            found = disp;
                            return false;
                        }
                        return true;
                    });
        return found;
    };

    auto scanCalcDims = [&](uint32_t calcDims) -> bool {
        uint32_t prevTarget = 0;
        uint32_t prevPos = 0;
        int foundParent = -1;
        bool matched = false;
        constexpr uint32_t kMaxConsecutiveCallGap = 96;

        ForEachInsn(img, calcDims, img.FunctionLen(calcDims, 2400),
                    [&](uint32_t pos, const uint8_t* p, const x64::Insn& insn) {
                        if (foundParent < 0) {
                            int disp = 0;
                            if (x64::DecodeReg64MemOp(
                                    insn, 0x8B, -1,
                                    tuning::kMenuItemParentOff.lo, tuning::kMenuItemParentOff.hi, disp) &&
                                (disp % 8) == 0 && x64::RegField(insn) == x64::MemBaseReg(insn)) {
                                foundParent = disp;
                            }
                        }
                        if (const uint8_t* t = x64::DecodeCallRel32(p, insn)) {
                            uint32_t tRva = img.ToRva(t);
                            if (img.IsTextRva(tRva) &&
                                IsNear(tRva, menuItemCalcPrefRva, tuning::kGetVerticalMarginRadius)) {
                                if (tRva == prevTarget && (pos - prevPos) <= kMaxConsecutiveCallGap &&
                                    FunctionCallsTarget(img, tRva, menuConfigInstRva)) {
                                    outGetVerticalMarginRva = tRva;
                                    if (foundParent < 0) foundParent = scanRootWalk(tRva);
                                    if (foundParent >= 0) outParentOffset = foundParent;
                                    matched = true;
                                    return false;
                                }
                                prevTarget = tRva;
                                prevPos = pos;
                            }
                        }
                        return true;
                    });
        return matched;
    };

    auto calls = CollectDirectCalls(img, menuItemCalcPrefRva, 0);
    // 1-hop when GetDimensions is inlined; 2-hop via GetDimensions on Chrome 159+.
    for (uint32_t c : calls) {
        if (IsNear(c, menuItemCalcPrefRva, tuning::kMenuItemCalleeRadius) &&
            img.FunctionLen(c, 0) >= tuning::kCalcDimsMinLen && scanCalcDims(c)) {
            return true;
        }
    }
    for (uint32_t c : calls) {
        uint32_t cLen = img.FunctionLen(c, 0);
        if (IsNear(c, menuItemCalcPrefRva, tuning::kMenuItemCalleeRadius) &&
            tuning::kGetDimsLen.Contains(cLen)) {
            for (uint32_t c2 : CollectDirectCalls(img, c, 0)) {
                if (IsNear(c2, menuItemCalcPrefRva, tuning::kMenuItemCalleeRadius) &&
                    img.FunctionLen(c2, 0) >= tuning::kCalcDimsMinLen && scanCalcDims(c2)) {
                    return true;
                }
            }
        }
    }
    return false;
}

inline bool FindUpdateMenuPartSizesAndIconsInLabel(
    const PeImage& img, uint32_t submenuCalcPrefRva, uint32_t menuConfigInstRva,
    uint32_t& outUpdatePartSizesRva, int& outIconsInLabelOffset) {
    TextWindow win = Window(img, submenuCalcPrefRva, tuning::kSubmenuScanRadius);
    uint32_t bestRva = 0;
    int bestOff = -1;
    int64_t bestDist = INT64_MAX;

    for (size_t i = 0; i < img.pdataCount; ++i) {
        uint32_t fnRva = img.pdata[i].BeginAddress;
        if (fnRva < win.lo) continue;
        if (fnRva >= win.hi) break;
        uint32_t len = img.pdata[i].EndAddress - fnRva;
        if (!tuning::kUpdatePartSizesLen.ContainsInclusive(len)) continue;

        bool callsCfg = false;
        int cmpCnt[512] = {};
        ForEachInsn(img, fnRva, len, [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
            if (const uint8_t* t = x64::DecodeCallRel32(p, insn)) {
                if (img.ToRva(t) == menuConfigInstRva) callsCfg = true;
            } else {
                int disp = 0;
                uint8_t imm = 0;
                if (x64::DecodeCmpByteMemImm(
                        p, insn, tuning::kMenuConfigBoolOff.lo, tuning::kMenuConfigBoolOff.hi, disp, imm) ||
                    x64::DecodeTestByteMemImm(
                        p, insn, tuning::kMenuConfigBoolOff.lo, tuning::kMenuConfigBoolOff.hi, disp, imm)) {
                    ++cmpCnt[disp];
                }
            }
            return true;
        });
        if (!callsCfg) continue;
        for (int d = tuning::kMenuConfigBoolOff.lo; d < tuning::kMenuConfigBoolOff.hi; ++d) {
            if (cmpCnt[d] >= tuning::kIconsInLabelMinChecks) {
                int64_t dist = std::llabs(int64_t(fnRva) - int64_t(submenuCalcPrefRva));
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

inline int DetectImageModelVariantIndexOffset(const PeImage& img, const ResolvedTargets& out) {
    auto scanHelper = [&](const void* fnPtr, bool allowCmpZero) -> int {
        if (!fnPtr) return -1;
        uint32_t rva = img.ToRva(static_cast<const uint8_t*>(fnPtr));
        int found = -1;
        ForEachInsn(img, rva, img.FunctionLen(rva, 64),
                    [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
                        int disp = 0;
                        uint8_t imm = 0;
                        if (allowCmpZero &&
                            x64::DecodeCmpByteMemImm(
                                p, insn, tuning::kVariantIndexOff.lo, tuning::kVariantIndexOff.hi,
                                disp, imm) &&
                            imm == 0) {
                            found = disp;
                            return false;
                        }
                        if (insn.map == 1 && insn.opcode == 0xB6 && x64::MemBaseReg(insn) >= 0 &&
                            insn.dispSize > 0 && tuning::kVariantIndexOff.Contains(insn.disp)) {
                            found = insn.disp;
                            return false;
                        }
                        return true;
                    },
                    /*stopAtRet=*/true);
        return found;
    };

    if (int off = scanHelper(out.fnImageModelIsVectorIcon, true); off >= 0) return off;
    if (int off = scanHelper(out.fnImageModelIsEmpty, false); off >= 0) return off;
    return tuning::kFallbackVariantIndexOff;
}

inline uint32_t FindSimpleMenuModelGetIconAt(
    const PeImage& img, const RdataPtrIndex& rdataPtrIndex, int variantIdxOff) {
    struct Candidate {
        uint32_t rva;
        int indirectBranches;
    };
    std::vector<Candidate> cands;
    constexpr uint32_t kMaxInitStoreGap = 32;

    for (const auto& [rva, info] : rdataPtrIndex) {
        if (info.count < tuning::kSimpleMenuMinVtableRefs) continue;
        const auto* rf = img.FindFunction(rva);
        if (!rf || rf->BeginAddress != rva) continue;
        uint32_t len = rf->EndAddress - rf->BeginAddress;
        if (!tuning::kSimpleMenuGetIconAtLen.ContainsInclusive(len)) continue;

        bool hasEmptyInit = false;
        int indirectCount = 0;
        int zeroStoreReg = -1;
        uint32_t zeroStorePos = 0;

        ForEachInsn(img, rva, len, [&](uint32_t pos, const uint8_t* p, const x64::Insn& insn) {
            if (insn.map == 0 && insn.opcode == 0xC6 && insn.immSize == 1 &&
                ((insn.modRm >> 3) & 7) == 0) {
                int baseReg = x64::MemBaseReg(insn);
                uint8_t imm = p[insn.immOffset];
                if (baseReg >= 0) {
                    if (insn.dispSize == 0 && imm == 0x00) {
                        zeroStoreReg = baseReg;
                        zeroStorePos = pos;
                    } else if (zeroStoreReg == baseReg && pos - zeroStorePos <= kMaxInitStoreGap &&
                               insn.dispSize > 0 && insn.disp == variantIdxOff && imm == 0xFF) {
                        hasEmptyInit = true;
                    }
                }
            } else if (x64::IsIndirectBranch(insn)) {
                ++indirectCount;
            }
            return true;
        });
        if (hasEmptyInit) cands.push_back({rva, indirectCount});
    }
    if (cands.size() == 1) return cands[0].rva;

    uint32_t matched = 0;
    for (const auto& c : cands) {
        if (c.indirectBranches >= tuning::kSimpleMenuMinIndirectBranches) {
            if (matched != 0) return 0;
            matched = c.rva;
        }
    }
    return matched;
}

inline void ResolveImageModelAndSetIcon(
    const PeImage& img, uint32_t appMenuItemVtableRva, ResolvedTargets& out) {
    auto slots = ReadVtableSlots(img, appMenuItemVtableRva, 128);
    uint32_t appActionChangedRva = 0;

    for (uint32_t fnRva : slots) {
        uint32_t len = img.FunctionLen(fnRva, 0);
        if (!tuning::kActionViewIfaceGetterLen.ContainsInclusive(len)) continue;

        ForEachInsn(img, fnRva, len, [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
            const uint8_t* lea = x64::DecodeLeaRip(p, insn);
            if (!lea) return true;
            uint32_t rva = img.ToRva(lea);
            if (!img.IsRdataRva(rva) || (rva % 8) != 0) return true;

            auto ifaceSlots = ReadVtableSlots(img, rva, 4);
            if (ifaceSlots.size() < 2 ||
                img.FunctionLen(ifaceSlots[1], 0) < tuning::kActionChangedMinLen) {
                return true;
            }
            auto candAppCalls = CollectDirectCalls(img, ifaceSlots[1], 0);
            if (candAppCalls.empty()) return true;
            auto baseCalls = CollectDirectCalls(img, candAppCalls[0], 0);
            for (size_t i = 0; i + 3 < baseCalls.size(); ++i) {
                if (baseCalls[i] == baseCalls[i + 2] && baseCalls[i] != baseCalls[i + 1]) {
                    appActionChangedRva = ifaceSlots[1];
                    out.fnImageModelIsEmpty = img.MutPtr(baseCalls[i + 1]);
                    out.fnMenuItemSetIcon = img.MutPtr(baseCalls[i + 3]);
                    return false;
                }
            }
            return true;
        });
        if (appActionChangedRva) break;
    }
    if (!appActionChangedRva || !out.fnMenuItemSetIcon) return;

    uint32_t setIconRva = img.ToRva(static_cast<const uint8_t*>(out.fnMenuItemSetIcon));
    const uint8_t* appFn = img.Ptr(appActionChangedRva);
    uint32_t appLimit = img.FunctionLen(appActionChangedRva, 2048);
    uint32_t prevCallRva = 0;
    constexpr int kMaxDtorFollowSteps = 8;

    ForEachInsn(img, appActionChangedRva, appLimit,
                [&](uint32_t pos, const uint8_t* p, const x64::Insn& insn) {
                    const uint8_t* t = x64::DecodeCallRel32(p, insn);
                    if (!t) return true;
                    uint32_t tRva = img.ToRva(t);
                    if (tRva == setIconRva && prevCallRva != 0) {
                        uint32_t dtorRva = 0;
                        uint32_t cur = pos + insn.length;
                        for (int step = 0; step < kMaxDtorFollowSteps && cur < appLimit; ++step) {
                            x64::Insn nextInsn;
                            if (!x64::Decode(appFn + cur, appLimit - cur, nextInsn)) break;
                            if (nextInsn.map == 0 && nextInsn.opcode == 0xEB && nextInsn.length == 2) {
                                int32_t nextCur = static_cast<int32_t>(cur + 2) +
                                                  static_cast<int8_t>(appFn[cur + 1]);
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
                                if (img.IsTextRva(cRva) &&
                                    img.FunctionLen(cRva, 0) >= tuning::kImageModelDtorMinLen) {
                                    dtorRva = cRva;
                                }
                                break;
                            }
                            if (nextInsn.map == 0 && nextInsn.opcode == 0xC3) break;
                            cur += nextInsn.length;
                        }

                        if (dtorRva) {
                            out.fnImageModelDtor = img.MutPtr(dtorRva);
                            uint32_t firstCall = 0;
                            uint32_t lastCallBeforeRet = 0;
                            ForEachInsn(img, prevCallRva, img.FunctionLen(prevCallRva, 1024),
                                        [&](uint32_t, const uint8_t* sp, const x64::Insn& sinsn) {
                                            if (const uint8_t* st = x64::DecodeCallRel32(sp, sinsn)) {
                                                uint32_t stRva = img.ToRva(st);
                                                if (img.IsTextRva(stRva)) {
                                                    if (!firstCall) firstCall = stRva;
                                                    lastCallBeforeRet = stRva;
                                                }
                                            }
                                            return true;
                                        },
                                        /*stopAtRet=*/true);
                            if (firstCall && lastCallBeforeRet && firstCall != lastCallBeforeRet) {
                                out.fnImageModelIsVectorIcon = img.MutPtr(firstCall);
                                out.fnImageModelCopyCtor = img.MutPtr(lastCallBeforeRet);
                            }
                            return false;
                        }
                    }
                    if (img.IsTextRva(tRva)) prevCallRva = tRva;
                    return true;
                });
}

inline void ResolveCardOffsetsFromConfigure(
    const PeImage& img, uint32_t configureRva, ResolvedTargets& out) {
    int lastQwordDisp[16];
    std::fill_n(lastQwordDisp, 16, -1);
    int itemReg = -1;

    ForEachInsn(img, configureRva, img.FunctionLen(configureRva, 2048),
                [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
                    if (itemReg < 0) {
                        int qDisp = 0;
                        if (x64::DecodeMovQwordMemReg(
                                insn, tuning::kMenuItemCardOff.lo, tuning::kMenuItemCardOff.hi, qDisp)) {
                            int r = x64::MemBaseReg(insn);
                            if (r >= 0) lastQwordDisp[r] = qDisp;
                        }
                        int bDisp = 0;
                        uint8_t imm = 0;
                        if (x64::DecodeByteMemImm(
                                p, insn, 0xC6, 0,
                                tuning::kMenuItemCardOff.lo, tuning::kMenuItemCardOff.hi, bDisp, imm) &&
                            imm == 1) {
                            int r = x64::MemBaseReg(insn);
                            if (r >= 0) {
                                itemReg = r;
                                out.cardFlagOffset = bDisp;
                                if (lastQwordDisp[r] >= tuning::kMenuItemCardOff.lo &&
                                    lastQwordDisp[r] < bDisp &&
                                    bDisp - lastQwordDisp[r] <= tuning::kMaxCardInsetGap) {
                                    out.cardInsetHasValOffset = lastQwordDisp[r] + 4;
                                }
                            }
                        }
                    } else if (x64::MemBaseReg(insn) == itemReg) {
                        int selLo = out.cardFlagOffset + 1;
                        int selHi = out.cardFlagOffset + tuning::kMaxSelectedBgGap;
                        int qDisp = 0;
                        if (x64::DecodeMovQwordMemReg(insn, selLo, selHi, qDisp)) {
                            out.selectedBgHasValOffset = qDisp + 4;
                            return false;
                        }
                        int bDisp = 0;
                        uint8_t imm = 0;
                        if (x64::DecodeByteMemImm(p, insn, 0xC6, 0, selLo, selHi, bDisp, imm) &&
                            imm == 1) {
                            out.selectedBgHasValOffset = bDisp;
                            return false;
                        }
                    }
                    return true;
                });
}

inline void ResolveActionChildrenAndVisible(
    const PeImage& img, uint32_t populateMenuRva, ResolvedTargets& out) {
    uint32_t limit = img.FunctionLen(populateMenuRva, 2048);

    // Arg3 (r8 = reg 8) is BaseAction* action.
    x64::RegTracker actionRegs(1u << 8);
    std::vector<int> candidateDisps;
    constexpr uint32_t kChildrenPrologueScanBytes = 256;
    ForEachInsn(img, populateMenuRva, std::min(limit, kChildrenPrologueScanBytes),
                [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
                    int disp = 0;
                    if (x64::DecodeReg64MemOp(
                            insn, 0x8B, -1,
                            tuning::kActionChildrenOff.lo, tuning::kActionChildrenOff.hi, disp) ||
                        x64::DecodeReg64MemOp(
                            insn, 0x8D, -1,
                            tuning::kActionChildrenOff.lo, tuning::kActionChildrenOff.hi, disp)) {
                        int baseReg = x64::MemBaseReg(insn);
                        if (actionRegs.Contains(baseReg) && (disp % 8) == 0) {
                            if (std::find(candidateDisps.begin(), candidateDisps.end(), disp) ==
                                candidateDisps.end()) {
                                candidateDisps.push_back(disp);
                            }
                            for (int prev : candidateDisps) {
                                if (prev + 8 == disp) {
                                    out.actionChildrenDataOffset = prev;
                                    out.actionChildrenCountOffset = disp;
                                    return false;
                                }
                                if (disp + 8 == prev) {
                                    out.actionChildrenDataOffset = disp;
                                    out.actionChildrenCountOffset = prev;
                                    return false;
                                }
                            }
                        }
                    }
                    actionRegs.Step(p, insn);
                    return true;
                });

    int lastVtblDisp = -1;
    uint32_t lastIndirectCallPos = 0;
    int indirectCallVtblDisp = -1;
    constexpr uint32_t kMaxPostVirtualCallGap = 32;
    ForEachInsn(img, populateMenuRva, limit,
                [&](uint32_t pos, const uint8_t* p, const x64::Insn& insn) {
                    if (x64::IsIndirectCall(insn)) {
                        lastIndirectCallPos = pos;
                        if (!insn.isRipRelative && insn.dispSize > 0 &&
                            tuning::kActionVtableOff.ContainsInclusive(insn.disp) &&
                            (insn.disp % 8) == 0) {
                            indirectCallVtblDisp = insn.disp;
                        } else {
                            indirectCallVtblDisp = lastVtblDisp;
                        }
                        return true;
                    }
                    if (lastIndirectCallPos != 0 && pos - lastIndirectCallPos <= kMaxPostVirtualCallGap) {
                        if (const uint8_t* t = x64::DecodeCallRel32(p, insn)) {
                            uint32_t tRva = img.ToRva(t);
                            if (img.IsTextRva(tRva) &&
                                img.FunctionLen(tRva, 0) <= tuning::kActionGetVisibleMaxLen) {
                                out.fnActionItemGetVisible = img.MutPtr(tRva);
                                if (indirectCallVtblDisp >= tuning::kActionVtableOff.lo) {
                                    out.actionGetItemVtableOff = indirectCallVtblDisp;
                                }
                                return false;
                            }
                        }
                    }
                    int disp = 0;
                    if (x64::DecodeReg64MemOp(
                            insn, 0x8B, -1,
                            tuning::kActionVtableOff.lo, tuning::kActionVtableOff.hi + 1, disp) &&
                        (disp % 8) == 0) {
                        lastVtblDisp = disp;
                    }
                    return true;
                });
}

inline bool LooksLikeAppendTitle(const PeImage& img, uint32_t fnRva, uint32_t imageModelDtorRva) {
    uint32_t len = img.FunctionLen(fnRva, 0);
    if (!tuning::kAppendTitleLen.ContainsInclusive(len)) return false;
    bool loadsMinus2 = false;
    bool callsDtor = false;
    ForEachInsn(img, fnRva, len, [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
        if (insn.map == 0 && insn.opcode >= 0xB8 && insn.opcode <= 0xBF && insn.immSize == 4) {
            uint32_t imm = 0;
            std::memcpy(&imm, p + insn.immOffset, 4);
            if (imm == tuning::kEmptyMenuItemCommand) loadsMinus2 = true;
        } else if (imageModelDtorRva) {
            if (const uint8_t* t = x64::DecodeCallRel32(p, insn)) {
                if (img.ToRva(t) == imageModelDtorRva) callsDtor = true;
            }
        }
        return true;
    });
    return loadsMinus2 || callsDtor;
}

inline void ResolveGlowUpTargets(
    const PeImage& img,
    const ViewClassInfo& blockInfo,
    const ViewClassInfo& footerInfo,
    uint32_t menuAreaAnchorRva,
    ResolvedTargets& out) {
    auto findSoleCaller = [&](const std::vector<uint32_t>& ctors) -> uint32_t {
        for (uint32_t fn : ctors) {
            auto callers = FindCallersInWindow(
                img, fn, Window(img, fn, tuning::kGlowUpCtorCallerRadius), false);
            if (callers.empty()) {
                callers = FindCallersInWindow(
                    img, fn, {img.textVa, img.textVa + img.textSize}, false);
            }
            if (callers.size() == 1 &&
                img.FunctionLen(callers[0], 0) >= tuning::kGlowUpSectionMinLen) {
                return callers[0];
            }
        }
        return 0;
    };

    uint32_t popBlock = findSoleCaller(blockInfo.ctorOrDtorRvas);
    uint32_t popFooter = findSoleCaller(footerInfo.ctorOrDtorRvas);
    if (!popBlock || !popFooter) return;

    out.fnPopulateBlockSection = img.MutPtr(popBlock);
    out.fnPopulateFooter = img.MutPtr(popFooter);

    auto blockCallers = FindCallersInWindow(
        img, popBlock, Window(img, popBlock, tuning::kGlowUpAreaRadius), false);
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

    std::vector<uint32_t> footerShortMenuCalls;
    for (uint32_t c : CollectDirectCalls(img, popFooter, 0)) {
        if (IsNear(c, menuAreaAnchorRva, tuning::kMenuAreaRadius) &&
            img.FunctionLen(c, 0) < tuning::kFooterShortHelperMaxLen) {
            footerShortMenuCalls.push_back(c);
        }
    }

    for (uint32_t c : menuCalls) {
        if (c == popMenu || c == popBlock || c == popFooter) continue;
        if (!IsNear(c, popMenu, tuning::kGlowUpAreaRadius)) continue;
        uint32_t cLen = img.FunctionLen(c, 0);

        if (!popDivider && tuning::kPopDividerLen.ContainsInclusive(cLen)) {
            for (uint32_t dc : CollectDirectCalls(img, c, 0)) {
                if (IsNear(dc, menuAreaAnchorRva, tuning::kMenuAreaRadius)) {
                    popDivider = c;
                    out.fnAppendSeparator = img.MutPtr(dc);
                    break;
                }
            }
            if (popDivider) continue;
        }

        if (!configureItem && tuning::kConfigureItemLen.ContainsInclusive(cLen)) {
            ForEachInsn(img, c, cLen, [&](uint32_t, const uint8_t* p, const x64::Insn& insn) {
                int disp = 0;
                uint8_t imm = 0;
                if (x64::DecodeByteMemImm(
                        p, insn, 0xC6, 0,
                        tuning::kMenuItemCardOff.lo, tuning::kMenuItemCardOff.hi, disp, imm) &&
                    imm == 1) {
                    configureItem = c;
                    return false;
                }
                return true;
            });
            if (configureItem) continue;
        }

        if (!popHeader && tuning::kPopHeaderLen.ContainsInclusive(cLen)) {
            bool callsAppendTitle = false;
            bool callsMenuArea = false;
            bool callsFooterShort = false;
            for (uint32_t hc : CollectDirectCalls(img, c, 0)) {
                if (IsNear(hc, menuAreaAnchorRva, tuning::kMenuAreaRadius)) {
                    callsMenuArea = true;
                    if (LooksLikeAppendTitle(img, hc, imageModelDtorRva)) callsAppendTitle = true;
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

    if (configureItem) {
        out.fnConfigureMenuItem = img.MutPtr(configureItem);
        ResolveCardOffsetsFromConfigure(img, configureItem, out);

        auto cfgCallers = FindCallersInWindow(
            img, configureItem, Window(img, popMenu, tuning::kGlowUpAreaRadius), false);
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
                    IsNear(mc, popMenu, tuning::kGlowUpAreaRadius) &&
                    img.FunctionLen(mc, 0) >= tuning::kActionAppendMinLen &&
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

inline bool LocateAll(
    const PeImage& img, ResolvedTargets& out, LocateDiagnostics* diag = nullptr) {
    out = {};
    if (diag) *diag = {};

    std::vector<uint32_t> allStrRvas;
    std::vector<size_t> strClassIdx;
    for (size_t i = 0; i < kNumViewClasses; ++i) {
        auto matches = detail::FindAllExactRdataStrings(img, kViewClassNames[i]);
        if (diag) {
            diag->classes[i].name = kViewClassNames[i];
            diag->classes[i].firstStrRva = matches.empty() ? 0 : matches[0];
        }
        for (uint32_t rva : matches) {
            allStrRvas.push_back(rva);
            strClassIdx.push_back(i);
        }
    }
    auto rdataPtrIndex = detail::BuildRdataPtrIndex(img);
    auto flatStrXrefs = detail::FindLeaXrefsBatch(img, allStrRvas);
    std::vector<std::vector<uint32_t>> strXrefs(kNumViewClasses);
    for (size_t k = 0; k < flatStrXrefs.size(); ++k) {
        auto& dst = strXrefs[strClassIdx[k]];
        dst.insert(dst.end(), flatStrXrefs[k].begin(), flatStrXrefs[k].end());
    }

    std::vector<uint32_t> metaVtables(kNumViewClasses, 0);
    for (size_t i = 0; i < kNumViewClasses; ++i) {
        metaVtables[i] = detail::TraceToMetaVtable(img, rdataPtrIndex, strXrefs[i]);
        if (diag) {
            diag->classes[i].strXrefCount = strXrefs[i].size();
            diag->classes[i].metaVtableRva = metaVtables[i];
        }
    }

    auto metaXrefs = detail::FindLeaXrefsBatch(img, metaVtables);
    detail::ViewClassInfo cls[kNumViewClasses];
    auto clsOf = [&](ViewClass vc) -> const detail::ViewClassInfo& {
        return cls[static_cast<size_t>(vc)];
    };

    for (size_t i = 0; i < kNumViewClasses; ++i) {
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
        if (diag) {
            diag->classes[i].ctorCount = cls[i].ctorOrDtorRvas.size();
            diag->classes[i].primaryVtableRva = cls[i].primaryVtableRva;
        }
    }

    if (uint32_t appItemVtbl = clsOf(ViewClass::kAppMenuItemView).primaryVtableRva) {
        out.vtableAppMenuItem = img.MutPtr(appItemVtbl);
        detail::ResolveImageModelAndSetIcon(img, appItemVtbl, out);
    }

    uint32_t sepCalcPrefRva = 0;
    size_t calcPrefSlot = 0;
    uint32_t menuConfigInstRva = 0;
    if (uint32_t sepVtbl = clsOf(ViewClass::kMenuSeparator).primaryVtableRva;
        sepVtbl && detail::FindSeparatorCalcPrefAndMenuConfig(
                       img, sepVtbl, sepCalcPrefRva, calcPrefSlot, menuConfigInstRva)) {
        out.fnSeparatorCalcPrefSize = img.MutPtr(sepCalcPrefRva);
        out.fnMenuConfigInstance = img.MutPtr(menuConfigInstRva);
        if (diag) diag->calcPrefSlot = calcPrefSlot;
    }

    if (uint32_t scrollVtbl = clsOf(ViewClass::kMenuScrollViewContainer).primaryVtableRva) {
        uint32_t cornerRadiusRva = 0;
        if (menuConfigInstRva) {
            cornerRadiusRva = detail::FindCornerRadiusForMenu(img, scrollVtbl, menuConfigInstRva);
            if (cornerRadiusRva) out.fnCornerRadiusForMenu = img.MutPtr(cornerRadiusRva);
        }
        out.useOuterBorderOffset = detail::ResolveUseOuterBorderFromScrollVtable(
            img, scrollVtbl, menuConfigInstRva, cornerRadiusRva);
    }

    if (uint32_t itemVtbl = clsOf(ViewClass::kMenuItemView).primaryVtableRva;
        itemVtbl && calcPrefSlot > 0 && menuConfigInstRva) {
        auto itemSlots = detail::ReadVtableSlots(img, itemVtbl, calcPrefSlot + 1);
        if (calcPrefSlot < itemSlots.size()) {
            uint32_t vmRva = 0;
            if (detail::FindVerticalMarginAndParentOffset(
                    img, itemSlots[calcPrefSlot], menuConfigInstRva, vmRva, out.parentMenuItemOffset)) {
                out.fnGetVerticalMargin = img.MutPtr(vmRva);
            }
        }
    }

    if (uint32_t subVtbl = clsOf(ViewClass::kSubmenuView).primaryVtableRva;
        subVtbl && calcPrefSlot > 0 && menuConfigInstRva) {
        auto subSlots = detail::ReadVtableSlots(img, subVtbl, calcPrefSlot + 1);
        if (calcPrefSlot < subSlots.size()) {
            uint32_t upsRva = 0;
            if (detail::FindUpdateMenuPartSizesAndIconsInLabel(
                    img, subSlots[calcPrefSlot], menuConfigInstRva, upsRva, out.iconsInLabelOffset)) {
                out.fnUpdateMenuPartSizes = img.MutPtr(upsRva);
            }
        }
    }

    int variantIdxOff = detail::DetectImageModelVariantIndexOffset(img, out);
    if (diag) diag->variantIdxOff = variantIdxOff;
    if (uint32_t iconAtRva = detail::FindSimpleMenuModelGetIconAt(img, rdataPtrIndex, variantIdxOff)) {
        out.fnSimpleMenuGetIconAt = img.MutPtr(iconAtRva);
    }

    if (sepCalcPrefRva) {
        detail::ResolveGlowUpTargets(
            img,
            clsOf(ViewClass::kAppMenuBlockView),
            clsOf(ViewClass::kAppMenuFooterView),
            sepCalcPrefRva,
            out);
    }

    return out.fnMenuConfigInstance != nullptr || out.fnGetVerticalMargin != nullptr ||
           out.fnCornerRadiusForMenu != nullptr;
}

}  // namespace chrome_loc
