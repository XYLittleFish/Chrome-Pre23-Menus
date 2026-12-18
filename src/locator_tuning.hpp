#pragma once

#include <cstdint>

namespace chrome_loc::tuning {

template <typename T>
struct Range {
    T lo;
    T hi;

    // Half-open [lo, hi).
    constexpr bool Contains(T v) const { return v >= lo && v < hi; }
    // Closed [lo, hi].
    constexpr bool ContainsInclusive(T v) const { return v >= lo && v <= hi; }
};

constexpr uint32_t kMenuSeparatorWidthPx = 10;       // ui/views/controls/menu/menu_separator.cc
constexpr uint32_t kEmptyMenuItemCommand = 0xFFFFFFFEu;  // MenuRunner::kEmptyMenuItemCommand (-2)
constexpr int kFallbackVariantIndexOff = 0x20;       // libc++ std::variant index in ui::ImageModel
constexpr Range<int> kVariantIndexOff{8, 128};

constexpr Range<int> kMenuConfigBoolOff{64, 512};     // views::MenuConfig bool flags
constexpr Range<int> kMenuItemParentOff{512, 1200};   // views::MenuItemView::parent_menu_item_
constexpr Range<int> kMenuItemCardOff{512, 4096};     // MenuItemView Glow Up card fields
constexpr Range<int> kActionChildrenOff{32, 256};     // actions::BaseAction::children_
constexpr Range<int> kActionVtableOff{8, 128};        // BaseAction::GetActionItem() slot (inclusive)
constexpr int kMaxCardInsetGap = 32;
constexpr int kMaxSelectedBgGap = 64;

constexpr uint32_t kMetaCallerRadius = 0x10000;
constexpr int kMetaTraceMaxDepth = 3;
constexpr uint32_t kScrollBorderRadius = 0x10000;
constexpr uint32_t kCornerRadiusMaxDist = 0x10000;
constexpr uint32_t kMenuItemCalleeRadius = 0x20000;
constexpr uint32_t kGetVerticalMarginRadius = 0x40000;
constexpr uint32_t kSubmenuScanRadius = 0x20000;
constexpr uint32_t kGlowUpCtorCallerRadius = 0x80000;
constexpr uint32_t kGlowUpAreaRadius = 0x40000;
constexpr uint32_t kMenuAreaRadius = 0x40000;

constexpr Range<uint32_t> kSepCalcPrefLen{32, 320};
constexpr Range<uint32_t> kCornerRadiusLen{32, 512};
constexpr uint32_t kScrollSlotMaxLen = 128;
constexpr uint32_t kCreateBorderMaxLen = 256;
constexpr uint32_t kCreateDefaultBorderMinLen = 128;
constexpr uint32_t kCalcDimsMinLen = 400;
constexpr Range<uint32_t> kGetDimsLen{32, 800};
constexpr Range<uint32_t> kUpdatePartSizesLen{150, 4096};
constexpr int kIconsInLabelMinChecks = 3;
constexpr Range<uint32_t> kSimpleMenuGetIconAtLen{64, 512};
constexpr uint32_t kSimpleMenuMinVtableRefs = 10;
constexpr int kSimpleMenuMinIndirectBranches = 2;
constexpr Range<uint32_t> kActionViewIfaceGetterLen{24, 256};
constexpr uint32_t kActionChangedMinLen = 200;
constexpr uint32_t kImageModelDtorMinLen = 64;
constexpr Range<uint32_t> kAppendTitleLen{48, 512};
constexpr uint32_t kGlowUpSectionMinLen = 150;
constexpr uint32_t kFooterShortHelperMaxLen = 96;
constexpr Range<uint32_t> kPopDividerLen{24, 320};
constexpr Range<uint32_t> kConfigureItemLen{150, 2048};
constexpr Range<uint32_t> kPopHeaderLen{200, 2500};
constexpr uint32_t kActionAppendMinLen = 300;
constexpr uint32_t kActionGetVisibleMaxLen = 48;

}  // namespace chrome_loc::tuning
