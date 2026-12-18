// Offline zero-PDB locator diagnostic CLI for chrome.dll (builds natively on Linux and Windows).
// Usage: locator_dump [--stable] <path/to/chrome.dll>
// With --stable, volatile RVAs and timing are omitted so two Chrome versions diff cleanly.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#else
using BYTE = uint8_t;
using WORD = uint16_t;
using DWORD = uint32_t;
using ULONGLONG = uint64_t;
using LONG = int32_t;
using HMODULE = void*;

constexpr WORD IMAGE_DOS_SIGNATURE = 0x5A4D;
constexpr DWORD IMAGE_NT_SIGNATURE = 0x00004550;
constexpr WORD IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B;
constexpr int IMAGE_DIRECTORY_ENTRY_RESOURCE = 2;
constexpr int IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3;
constexpr int IMAGE_NUMBEROF_DIRECTORY_ENTRIES = 16;

#pragma pack(push, 1)
struct IMAGE_DOS_HEADER {
    WORD e_magic;
    WORD e_cblp;
    WORD e_cp;
    WORD e_crlc;
    WORD e_cparhdr;
    WORD e_minalloc;
    WORD e_maxalloc;
    WORD e_ss;
    WORD e_sp;
    WORD e_csum;
    WORD e_ip;
    WORD e_cs;
    WORD e_lfarlc;
    WORD e_ovno;
    WORD e_res[4];
    WORD e_oemid;
    WORD e_oeminfo;
    WORD e_res2[10];
    LONG e_lfanew;
};

struct IMAGE_FILE_HEADER {
    WORD Machine;
    WORD NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD SizeOfOptionalHeader;
    WORD Characteristics;
};

struct IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress;
    DWORD Size;
};

struct IMAGE_OPTIONAL_HEADER64 {
    WORD Magic;
    BYTE MajorLinkerVersion;
    BYTE MinorLinkerVersion;
    DWORD SizeOfCode;
    DWORD SizeOfInitializedData;
    DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint;
    DWORD BaseOfCode;
    ULONGLONG ImageBase;
    DWORD SectionAlignment;
    DWORD FileAlignment;
    WORD MajorOperatingSystemVersion;
    WORD MinorOperatingSystemVersion;
    WORD MajorImageVersion;
    WORD MinorImageVersion;
    WORD MajorSubsystemVersion;
    WORD MinorSubsystemVersion;
    DWORD Win32VersionValue;
    DWORD SizeOfImage;
    DWORD SizeOfHeaders;
    DWORD CheckSum;
    WORD Subsystem;
    WORD DllCharacteristics;
    ULONGLONG SizeOfStackReserve;
    ULONGLONG SizeOfStackCommit;
    ULONGLONG SizeOfHeapReserve;
    ULONGLONG SizeOfHeapCommit;
    DWORD LoaderFlags;
    DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
};

struct IMAGE_NT_HEADERS64 {
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
};

struct IMAGE_SECTION_HEADER {
    BYTE Name[8];
    union {
        DWORD PhysicalAddress;
        DWORD VirtualSize;
    } Misc;
    DWORD VirtualAddress;
    DWORD SizeOfRawData;
    DWORD PointerToRawData;
    DWORD PointerToRelocations;
    DWORD PointerToLinenumbers;
    WORD NumberOfRelocations;
    WORD NumberOfLinenumbers;
    DWORD Characteristics;
};

struct IMAGE_RUNTIME_FUNCTION_ENTRY {
    DWORD BeginAddress;
    DWORD EndAddress;
    DWORD UnwindData;
};
#pragma pack(pop)

inline const IMAGE_SECTION_HEADER* IMAGE_FIRST_SECTION(const IMAGE_NT_HEADERS64* nt) {
    return reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        reinterpret_cast<const uint8_t*>(&nt->OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader);
}
#endif

#include "../src/chrome_locator.hpp"

namespace {

bool ExtractPeFileVersion(const uint8_t* mapped, uint32_t imgSize, char* outBuf, size_t outCap) {
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(mapped);
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(mapped + dos->e_lfanew);
    const auto& rsrc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
    if (!rsrc.VirtualAddress || rsrc.Size < 52 || rsrc.VirtualAddress + rsrc.Size > imgSize) {
        return false;
    }
    const uint8_t* base = mapped + rsrc.VirtualAddress;
    constexpr uint32_t kVsFixedFileInfoSig = 0xFEEF04BDu;
    for (uint32_t i = 0; i + 52 <= rsrc.Size; i += 4) {
        uint32_t sig = 0;
        std::memcpy(&sig, base + i, 4);
        if (sig == kVsFixedFileInfoSig) {
            uint32_t ms = 0, ls = 0;
            std::memcpy(&ms, base + i + 8, 4);
            std::memcpy(&ls, base + i + 12, 4);
            std::snprintf(outBuf, outCap, "%u.%u.%u.%u",
                          (ms >> 16) & 0xFFFFu, ms & 0xFFFFu,
                          (ls >> 16) & 0xFFFFu, ls & 0xFFFFu);
            return true;
        }
    }
    return false;
}

}  // namespace

int main(int argc, char** argv) {
    bool stableMode = false;
    const char* dllPath = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--stable") == 0) {
            stableMode = true;
        } else if (!dllPath) {
            dllPath = argv[i];
        }
    }
    if (!dllPath) {
        std::fprintf(stderr, "Usage: locator_dump [--stable] <path/to/chrome.dll>\n");
        return 2;
    }

    FILE* fp = std::fopen(dllPath, "rb");
    if (!fp) {
        std::perror("fopen");
        return 1;
    }
    std::fseek(fp, 0, SEEK_END);
    long fileSize = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    if (fileSize <= 0) {
        std::fclose(fp);
        std::fprintf(stderr, "Empty or unreadable file: %s\n", dllPath);
        return 1;
    }
    std::vector<uint8_t> raw(static_cast<size_t>(fileSize));
    if (std::fread(raw.data(), 1, raw.size(), fp) != raw.size()) {
        std::fclose(fp);
        std::fprintf(stderr, "Short read: %s\n", dllPath);
        return 1;
    }
    std::fclose(fp);

    if (raw.size() < sizeof(IMAGE_DOS_HEADER)) return 1;
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > raw.size()) {
        std::fprintf(stderr, "Not a valid PE64 file: %s\n", dllPath);
        return 1;
    }
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    uint32_t imgSize = nt->OptionalHeader.SizeOfImage;
    uint64_t imgBase = nt->OptionalHeader.ImageBase;

    std::vector<uint8_t> mapped(imgSize, 0);
    uint32_t hdrCopy = std::min<uint32_t>(nt->OptionalHeader.SizeOfHeaders, imgSize);
    std::memcpy(mapped.data(), raw.data(), hdrCopy);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (!sec[i].PointerToRawData || sec[i].VirtualAddress >= imgSize) continue;
        uint32_t maxRaw = static_cast<uint32_t>(raw.size() - sec[i].PointerToRawData);
        uint32_t copySz = std::min<uint32_t>(
            {static_cast<uint32_t>(sec[i].SizeOfRawData), maxRaw,
             imgSize - static_cast<uint32_t>(sec[i].VirtualAddress)});
        std::memcpy(mapped.data() + sec[i].VirtualAddress, raw.data() + sec[i].PointerToRawData, copySz);
    }
    raw.clear();
    raw.shrink_to_fit();

    char verBuf[64] = "unknown";
    ExtractPeFileVersion(mapped.data(), imgSize, verBuf, sizeof(verBuf));

    chrome_loc::PeImage img;
    if (!img.InitFromMappedBuffer(mapped.data(), imgBase)) {
        std::fprintf(stderr, "Failed to parse PE sections/.pdata\n");
        return 1;
    }

    auto t0 = std::chrono::steady_clock::now();
    chrome_loc::ResolvedTargets t;
    chrome_loc::LocateDiagnostics diag;
    bool ok = chrome_loc::LocateAll(img, t, &diag);
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now() - t0)
                         .count();

    std::printf("chrome_version = %s\n", verBuf);
    std::printf("locate_ok      = %s\n", ok ? "true" : "false");
    std::printf("calc_pref_slot = %zu\n", diag.calcPrefSlot);
    std::printf("variant_idx    = +0x%X\n", diag.variantIdxOff);
    if (!stableMode) {
        std::printf("scan_ms        = %lld\n", static_cast<long long>(elapsedMs));
        std::printf("pdata_entries  = %zu\n", img.pdataCount);
    }

    std::printf("\n[Classes]\n");
    for (size_t i = 0; i < chrome_loc::kNumViewClasses; ++i) {
        const auto& c = diag.classes[i];
        if (stableMode) {
            std::printf("  %-24s status=%-4s str_xrefs=%zu ctors=%zu\n",
                        c.name, c.primaryVtableRva ? "OK" : "MISS", c.strXrefCount, c.ctorCount);
        } else {
            std::printf("  %-24s status=%-4s str=0x%08X xrefs=%zu meta=0x%08X ctors=%zu vtbl=0x%08X\n",
                        c.name, c.primaryVtableRva ? "OK" : "MISS",
                        c.firstStrRva, c.strXrefCount, c.metaVtableRva, c.ctorCount, c.primaryVtableRva);
        }
    }

    struct TargetRow {
        const char* name;
        void* ptr;
        bool isVtable;
    };
    const TargetRow rows[] = {
        {"MenuConfig::instance", t.fnMenuConfigInstance, false},
        {"MenuConfig::CornerRadiusForMenu", t.fnCornerRadiusForMenu, false},
        {"MenuSeparator::CalculatePreferredSize", t.fnSeparatorCalcPrefSize, false},
        {"MenuItemView::GetVerticalMargin", t.fnGetVerticalMargin, false},
        {"SubmenuView::UpdateMenuPartSizes", t.fnUpdateMenuPartSizes, false},
        {"SimpleMenuModel::GetIconAt", t.fnSimpleMenuGetIconAt, false},
        {"MenuItemView::SetIcon", t.fnMenuItemSetIcon, false},
        {"ImageModel::IsEmpty", t.fnImageModelIsEmpty, false},
        {"ImageModel::IsVectorIcon", t.fnImageModelIsVectorIcon, false},
        {"ImageModel::ImageModel(copy)", t.fnImageModelCopyCtor, false},
        {"ImageModel::~ImageModel", t.fnImageModelDtor, false},
        {"AppMenuItemView::vtable", t.vtableAppMenuItem, true},
        {"ActionAppMenu::PopulateMenu", t.fnPopulateMenu, false},
        {"ActionAppMenu::AppendMenuItem", t.fnActionAppendMenuItem, false},
        {"ActionAppMenu::ConfigureMenuItem", t.fnConfigureMenuItem, false},
        {"ActionAppMenu::PopulateBlockSection", t.fnPopulateBlockSection, false},
        {"ActionAppMenu::PopulateFooter", t.fnPopulateFooter, false},
        {"ActionAppMenu::PopulateHeader", t.fnPopulateHeader, false},
        {"ActionAppMenu::PopulateDivider", t.fnPopulateDivider, false},
        {"MenuItemView::AppendSeparator", t.fnAppendSeparator, false},
        {"ActionItem::GetVisible", t.fnActionItemGetVisible, false},
    };

    int missCount = 0;
    std::printf("\n[Targets]\n");
    for (const auto& r : rows) {
        if (!r.ptr) {
            ++missCount;
            std::printf("  [MISS] %-38s\n", r.name);
            continue;
        }
        uint32_t rva = img.ToRva(static_cast<const uint8_t*>(r.ptr));
        uint32_t len = r.isVtable ? 0 : img.FunctionLen(rva, 0);
        if (stableMode) {
            if (r.isVtable) std::printf("  [ OK ] %-38s vtable\n", r.name);
            else if (len > 0) std::printf("  [ OK ] %-38s len=%u\n", r.name, len);
            else std::printf("  [ OK ] %-38s leaf\n", r.name);
        } else {
            if (r.isVtable) std::printf("  [ OK ] %-38s RVA=0x%08X vtable\n", r.name, rva);
            else if (len > 0) std::printf("  [ OK ] %-38s RVA=0x%08X len=%u\n", r.name, rva, len);
            else std::printf("  [ OK ] %-38s RVA=0x%08X leaf\n", r.name, rva);
        }
    }

    struct OffsetRow {
        const char* name;
        int value;
    };
    const OffsetRow offsets[] = {
        {"MenuConfig::icons_in_label", t.iconsInLabelOffset},
        {"MenuConfig::use_outer_border", t.useOuterBorderOffset},
        {"MenuItemView::parent_menu_item_", t.parentMenuItemOffset},
        {"MenuItemView::container_horizontal_insets_.has_value", t.cardInsetHasValOffset},
        {"MenuItemView::use_container_background_", t.cardFlagOffset},
        {"MenuItemView::selected_background_color_id_.has_value", t.selectedBgHasValOffset},
        {"BaseAction::children_.data", t.actionChildrenDataOffset},
        {"BaseAction::children_.size", t.actionChildrenCountOffset},
        {"BaseAction::GetActionItem_vtable", t.actionGetItemVtableOff},
    };
    std::printf("\n[Offsets]\n");
    for (const auto& o : offsets) {
        if (o.value < 0) ++missCount;
        std::printf("  %-54s = %+d\n", o.name, o.value);
    }

    return (ok && missCount == 0) ? 0 : 1;
}
