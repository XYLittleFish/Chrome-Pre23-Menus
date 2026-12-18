#pragma once
// Self-contained x86-64 instruction length and operand decoder.
// Covers Legacy prefixes, REX, 1/2/3-byte opcodes (0F / 0F 38 / 0F 3A), and VEX (C4/C5).

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace x64 {

struct Insn {
    uint8_t length = 0;  // 0 indicates decode failure
    uint8_t rex = 0;
    uint8_t opcode = 0;
    uint8_t map = 0;     // 0=1-byte, 1=0F, 2=0F38, 3=0F3A, 4=VEX
    bool hasModRm = false;
    uint8_t modRm = 0;
    bool isRipRelative = false;
    uint8_t dispOffset = 0;
    uint8_t dispSize = 0;
    int32_t disp = 0;
    uint8_t immOffset = 0;
    uint8_t immSize = 0;
};

namespace detail {

constexpr uint8_t kModRm  = 1 << 0;
constexpr uint8_t kImm8   = 1 << 1;
constexpr uint8_t kImm16  = 1 << 2;
constexpr uint8_t kImm32  = 1 << 3;  // Reduced to 16-bit by 0x66 prefix
constexpr uint8_t kImm32W = 1 << 4;  // 16-bit with 0x66; 64-bit with REX.W (B8..BF)
constexpr uint8_t kGrp3   = 1 << 5;  // F6/F7: /0 and /1 (TEST) carry an immediate
constexpr uint8_t kMoffs  = 1 << 6;  // A0..A3: 64-bit moffs (32-bit with 0x67)

constexpr uint8_t kOneByteFlags[256] = {
    // 00..0F
    kModRm, kModRm, kModRm, kModRm, kImm8, kImm32, 0, 0,
    kModRm, kModRm, kModRm, kModRm, kImm8, kImm32, 0, 0,
    // 10..1F
    kModRm, kModRm, kModRm, kModRm, kImm8, kImm32, 0, 0,
    kModRm, kModRm, kModRm, kModRm, kImm8, kImm32, 0, 0,
    // 20..2F
    kModRm, kModRm, kModRm, kModRm, kImm8, kImm32, 0, 0,
    kModRm, kModRm, kModRm, kModRm, kImm8, kImm32, 0, 0,
    // 30..3F
    kModRm, kModRm, kModRm, kModRm, kImm8, kImm32, 0, 0,
    kModRm, kModRm, kModRm, kModRm, kImm8, kImm32, 0, 0,
    // 40..4F (REX prefixes, consumed earlier)
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    // 50..5F (PUSH/POP r64)
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    // 60..6F
    0, 0, 0, kModRm, 0, 0, 0, 0,
    kImm32, kModRm | kImm32, kImm8, kModRm | kImm8, 0, 0, 0, 0,
    // 70..7F (Jcc rel8)
    kImm8, kImm8, kImm8, kImm8, kImm8, kImm8, kImm8, kImm8,
    kImm8, kImm8, kImm8, kImm8, kImm8, kImm8, kImm8, kImm8,
    // 80..8F
    kModRm | kImm8, kModRm | kImm32, kModRm | kImm8, kModRm | kImm8,
    kModRm, kModRm, kModRm, kModRm,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    // 90..9F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    // A0..AF
    kMoffs, kMoffs, kMoffs, kMoffs, 0, 0, 0, 0,
    kImm8, kImm32, 0, 0, 0, 0, 0, 0,
    // B0..BF (MOV r8, imm8 / MOV r64, imm)
    kImm8, kImm8, kImm8, kImm8, kImm8, kImm8, kImm8, kImm8,
    kImm32W, kImm32W, kImm32W, kImm32W, kImm32W, kImm32W, kImm32W, kImm32W,
    // C0..CF
    kModRm | kImm8, kModRm | kImm8, kImm16, 0,
    0, 0, kModRm | kImm8, kModRm | kImm32,
    kImm16 | kImm8, 0, kImm16, 0, 0, kImm8, 0, 0,
    // D0..DF
    kModRm, kModRm, kModRm, kModRm, kImm8, kImm8, 0, 0,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    // E0..EF
    kImm8, kImm8, kImm8, kImm8, kImm8, kImm8, kImm8, kImm8,
    kImm32, kImm32, 0, kImm8, 0, 0, 0, 0,
    // F0..FF
    0, 0, 0, 0, 0, 0, kModRm | kGrp3, kModRm | kGrp3,
    0, 0, 0, 0, 0, 0, kModRm, kModRm,
};

constexpr uint8_t kTwoByteFlags[256] = {
    // 00..0F
    kModRm, kModRm, kModRm, kModRm, 0, 0, 0, 0,
    0, 0, 0, 0, 0, kModRm, 0, kModRm | kImm8,
    // 10..1F (SSE/NOP)
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    // 20..2F
    kModRm, kModRm, kModRm, kModRm, 0, 0, 0, 0,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    // 30..3F (0F 38 / 0F 3A handled separately)
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    // 40..4F (CMOVcc)
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    // 50..5F (SSE arithmetic)
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    // 60..6F
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    // 70..7F
    kModRm | kImm8, kModRm | kImm8, kModRm | kImm8, kModRm | kImm8,
    kModRm, kModRm, kModRm, 0,
    kModRm, kModRm, 0, 0, kModRm, kModRm, kModRm, kModRm,
    // 80..8F (Jcc rel32)
    kImm32, kImm32, kImm32, kImm32, kImm32, kImm32, kImm32, kImm32,
    kImm32, kImm32, kImm32, kImm32, kImm32, kImm32, kImm32, kImm32,
    // 90..9F (SETcc)
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    // A0..AF
    0, 0, 0, kModRm, kModRm | kImm8, kModRm, 0, 0,
    0, 0, 0, kModRm, kModRm | kImm8, kModRm, kModRm, kModRm,
    // B0..BF
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    kModRm, kModRm, kModRm | kImm8, kModRm, kModRm, kModRm, kModRm, kModRm,
    // C0..CF
    kModRm, kModRm, kModRm | kImm8, kModRm,
    kModRm | kImm8, kModRm | kImm8, kModRm | kImm8, kModRm,
    0, 0, 0, 0, 0, 0, 0, 0,
    // D0..DF
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    // E0..EF
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    // F0..FF
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
    kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm, kModRm,
};

inline bool ParseModRm(const uint8_t* p, size_t maxLen, size_t& pos, Insn& out) {
    if (pos >= maxLen) return false;
    out.hasModRm = true;
    uint8_t modrm = p[pos++];
    out.modRm = modrm;

    uint8_t mod = modrm >> 6;
    uint8_t rm = modrm & 7;
    if (mod == 3) return true;

    bool hasSib = (rm == 4);
    uint8_t sib = 0;
    if (hasSib) {
        if (pos >= maxLen) return false;
        sib = p[pos++];
    }

    if (mod == 0) {
        if (rm == 5) {
            out.isRipRelative = true;
            out.dispSize = 4;
        } else if (hasSib && (sib & 7) == 5) {
            out.dispSize = 4;
        }
    } else if (mod == 1) {
        out.dispSize = 1;
    } else if (mod == 2) {
        out.dispSize = 4;
    }

    if (out.dispSize > 0) {
        if (pos + out.dispSize > maxLen) return false;
        out.dispOffset = static_cast<uint8_t>(pos);
        if (out.dispSize == 1) {
            out.disp = static_cast<int8_t>(p[pos]);
        } else {
            int32_t d32 = 0;
            std::memcpy(&d32, p + pos, 4);
            out.disp = d32;
        }
        pos += out.dispSize;
    }
    return true;
}

}  // namespace detail

inline bool Decode(const uint8_t* p, size_t maxLen, Insn& out) {
    out = {};
    if (!p || maxLen == 0) return false;
    if (maxLen > 15) maxLen = 15;

    size_t pos = 0;
    bool has66 = false;
    bool has67 = false;

    // Legacy prefixes
    while (pos < maxLen) {
        uint8_t b = p[pos];
        if (b == 0x66) { has66 = true; ++pos; }
        else if (b == 0x67) { has67 = true; ++pos; }
        else if (b == 0xF0 || b == 0xF2 || b == 0xF3 ||
                 b == 0x2E || b == 0x3E || b == 0x26 || b == 0x36 || b == 0x64 || b == 0x65) {
            ++pos;
        } else {
            break;
        }
    }
    if (pos >= maxLen) return false;

    // VEX prefix (always VEX in 64-bit mode)
    if (p[pos] == 0xC5 || p[pos] == 0xC4) {
        out.map = 4;
        bool vex3 = (p[pos] == 0xC4);
        uint8_t mmmmm = 1;
        if (vex3) {
            if (pos + 4 > maxLen) return false;
            mmmmm = p[pos + 1] & 0x1F;
            pos += 3;
        } else {
            if (pos + 3 > maxLen) return false;
            pos += 2;
        }
        uint8_t op = p[pos++];
        out.opcode = op;
        if (mmmmm == 1 && op == 0x77) {  // VZEROUPPER / VZEROALL
            out.length = static_cast<uint8_t>(pos);
            return true;
        }
        if (!detail::ParseModRm(p, maxLen, pos, out)) return false;
        uint8_t imm = 0;
        if (mmmmm == 3) {
            imm = 1;  // 0F 3A map always takes imm8
        } else if (mmmmm == 1) {
            uint8_t f = detail::kTwoByteFlags[op];
            if (f & detail::kImm8) imm = 1;
        }
        if (pos + imm > maxLen) return false;
        if (imm) { out.immOffset = static_cast<uint8_t>(pos); out.immSize = imm; pos += imm; }
        out.length = static_cast<uint8_t>(pos);
        return true;
    }

    // REX prefix (40..4F)
    if ((p[pos] & 0xF0) == 0x40) {
        out.rex = p[pos++];
        if (pos >= maxLen) return false;
    }

    bool rexW = (out.rex & 0x08) != 0;
    uint8_t flags = 0;
    uint8_t op = p[pos++];
    out.opcode = op;

    if (op == 0x0F) {
        if (pos >= maxLen) return false;
        uint8_t op2 = p[pos++];
        out.opcode = op2;
        if (op2 == 0x38) {
            if (pos >= maxLen) return false;
            out.map = 2;
            out.opcode = p[pos++];
            flags = detail::kModRm;
        } else if (op2 == 0x3A) {
            if (pos >= maxLen) return false;
            out.map = 3;
            out.opcode = p[pos++];
            flags = detail::kModRm | detail::kImm8;
        } else {
            out.map = 1;
            flags = detail::kTwoByteFlags[op2];
        }
    } else {
        out.map = 0;
        flags = detail::kOneByteFlags[op];
    }

    if (flags & detail::kModRm) {
        if (!detail::ParseModRm(p, maxLen, pos, out)) return false;
    }

    uint8_t imm = 0;
    if (flags & detail::kMoffs) {
        imm = has67 ? 4 : 8;
    } else if (flags & detail::kGrp3) {
        uint8_t reg = (out.modRm >> 3) & 7;
        if (reg == 0 || reg == 1) {  // TEST r/m, imm
            if (out.opcode == 0xF6) imm = 1;
            else imm = (has66 && !rexW) ? 2 : 4;
        }
    } else {
        if (flags & detail::kImm8) imm += 1;
        if (flags & detail::kImm16) imm += 2;
        if (flags & detail::kImm32) {
            // 0x66 shrinks imm32 to imm16 only for non-branch instructions without REX.W.
            bool isBranch = (out.map == 0 && (out.opcode == 0xE8 || out.opcode == 0xE9)) ||
                            (out.map == 1 && (out.opcode >= 0x80 && out.opcode <= 0x8F));
            imm += (!isBranch && has66 && !rexW) ? 2 : 4;
        }
        if (flags & detail::kImm32W) {
            if (rexW) imm += 8;
            else if (has66) imm += 2;
            else imm += 4;
        }
    }

    if (pos + imm > maxLen) return false;
    if (imm > 0) {
        out.immOffset = static_cast<uint8_t>(pos);
        out.immSize = imm;
        pos += imm;
    }

    out.length = static_cast<uint8_t>(pos);
    return out.length > 0 && out.length <= 15;
}

inline const uint8_t* DecodeRel32(const uint8_t* p, const Insn& insn, uint8_t opcode) {
    if (insn.length != 5 || insn.map != 0 || p[0] != opcode) return nullptr;
    int32_t rel = 0;
    std::memcpy(&rel, p + 1, sizeof(rel));
    return p + 5 + rel;
}

inline const uint8_t* DecodeCallRel32(const uint8_t* p, const Insn& insn) {
    return DecodeRel32(p, insn, 0xE8);
}

inline const uint8_t* DecodeJmpRel32(const uint8_t* p, const Insn& insn) {
    return DecodeRel32(p, insn, 0xE9);
}

// Decodes `lea reg64, [rip + disp32]` and returns the absolute target address.
inline const uint8_t* DecodeLeaRip(const uint8_t* p, const Insn& insn) {
    if (insn.map != 0 || insn.opcode != 0x8D || !insn.isRipRelative || insn.dispSize != 4) {
        return nullptr;
    }
    return p + insn.length + insn.disp;
}

// Win64 ABI volatile GPR mask: rax(0), rcx(1), rdx(2), r8(8), r9(9), r10(10), r11(11).
constexpr uint16_t kWin64VolatileGprMask = 0x0F07u;

inline int RegField(const Insn& insn) {
    return ((insn.modRm >> 3) & 7) | ((insn.rex & 4) ? 8 : 0);
}

inline int RmField(const Insn& insn) {
    return (insn.modRm & 7) | ((insn.rex & 1) ? 8 : 0);
}

// Returns the 4-bit base register index (0..15) for a non-SIB memory operand, or -1 if invalid/SIB.
inline int MemBaseReg(const Insn& insn) {
    if (!insn.hasModRm || insn.isRipRelative || (insn.modRm >> 6) == 3 || (insn.modRm & 7) == 4) {
        return -1;
    }
    return RmField(insn);
}

inline bool IsMovReg64Reg64(const Insn& insn, int& srcOut, int& dstOut) {
    if (insn.map != 0 || (insn.opcode != 0x89 && insn.opcode != 0x8B) ||
        (insn.rex & 0x08) == 0 || !insn.hasModRm || (insn.modRm >> 6) != 3) {
        return false;
    }
    int r = RegField(insn);
    int rm = RmField(insn);
    srcOut = (insn.opcode == 0x89) ? r : rm;
    dstOut = (insn.opcode == 0x89) ? rm : r;
    return true;
}

inline bool IsIndirectCall(const Insn& insn) {
    return insn.map == 0 && insn.opcode == 0xFF && insn.hasModRm && ((insn.modRm >> 3) & 7) == 2;
}

inline bool IsIndirectBranch(const Insn& insn) {
    if (insn.map != 0 || insn.opcode != 0xFF || !insn.hasModRm) return false;
    uint8_t reg = (insn.modRm >> 3) & 7;
    return reg == 2 || reg == 4;
}

// Tracks which x64 GPRs currently alias a tracked pointer across register copies, loads, and calls.
class RegTracker {
public:
    explicit RegTracker(uint16_t initialMask = 0) : mask_(initialMask) {}

    void Reset(uint16_t mask) { mask_ = mask; }
    void Set(int reg) { if (reg >= 0 && reg < 16) mask_ |= static_cast<uint16_t>(1u << reg); }
    void Clear(int reg) { if (reg >= 0 && reg < 16) mask_ &= ~static_cast<uint16_t>(1u << reg); }
    bool Contains(int reg) const { return reg >= 0 && reg < 16 && (mask_ & (1u << reg)) != 0; }
    bool Empty() const { return mask_ == 0; }

    void OnCall() { mask_ &= ~kWin64VolatileGprMask; }

    void Step(const uint8_t* p, const Insn& insn) {
        if (DecodeCallRel32(p, insn) || IsIndirectCall(insn)) {
            OnCall();
            return;
        }
        int src = 0, dst = 0;
        if (IsMovReg64Reg64(insn, src, dst)) {
            if (Contains(src)) Set(dst);
            else Clear(dst);
            return;
        }
        if (insn.map == 0 && (insn.opcode == 0x8B || insn.opcode == 0x8D) && insn.hasModRm) {
            Clear(RegField(insn));
        } else if (insn.map == 0 && (insn.opcode == 0x31 || insn.opcode == 0x33) &&
                   insn.hasModRm && (insn.modRm >> 6) == 3 && RegField(insn) == RmField(insn)) {
            Clear(RegField(insn));
        }
    }

private:
    uint16_t mask_ = 0;
};

// Decodes `cmp/mov/test byte ptr [reg + disp], imm8` (0x80 /7 = CMP, 0xC6 /0 = MOV, 0xF6 /0 = TEST).
inline bool DecodeByteMemImm(
    const uint8_t* p, const Insn& insn, uint8_t opcode, uint8_t regField,
    int minDisp, int maxDisp, int& dispOut, uint8_t& immOut) {
    if (insn.map != 0 || insn.opcode != opcode || MemBaseReg(insn) < 0 ||
        insn.dispSize == 0 || insn.immSize != 1) {
        return false;
    }
    if (((insn.modRm >> 3) & 7) != regField) return false;
    uint8_t imm = p[insn.immOffset];
    if (insn.disp < minDisp || insn.disp >= maxDisp || imm > 1) return false;
    dispOut = insn.disp;
    immOut = imm;
    return true;
}

inline bool DecodeCmpByteMemImm(
    const uint8_t* p, const Insn& insn, int minDisp, int maxDisp, int& dispOut, uint8_t& immOut) {
    return DecodeByteMemImm(p, insn, 0x80, 7, minDisp, maxDisp, dispOut, immOut);
}

inline bool DecodeTestByteMemImm(
    const uint8_t* p, const Insn& insn, int minDisp, int maxDisp, int& dispOut, uint8_t& immOut) {
    return DecodeByteMemImm(p, insn, 0xF6, 0, minDisp, maxDisp, dispOut, immOut);
}

// Decodes `mov qword ptr [reg + disp], reg64` (REX.W + 0x89, excluding SIB).
inline bool DecodeMovQwordMemReg(
    const Insn& insn, int minDisp, int maxDisp, int& dispOut) {
    if (insn.map != 0 || insn.opcode != 0x89 || (insn.rex & 0x08) == 0 ||
        MemBaseReg(insn) < 0 || insn.dispSize == 0) {
        return false;
    }
    if (insn.disp < minDisp || insn.disp >= maxDisp) return false;
    dispOut = insn.disp;
    return true;
}

// Decodes `mov/lea reg64, [baseReg + disp]` (REX.W + 0x8B/0x8D, excluding SIB).
inline bool DecodeReg64MemOp(
    const Insn& insn, uint8_t opcode, int requiredBaseReg,
    int minDisp, int maxDisp, int& dispOut) {
    int baseReg = MemBaseReg(insn);
    if (insn.map != 0 || insn.opcode != opcode || (insn.rex & 0x08) == 0 ||
        baseReg < 0 || insn.dispSize == 0) {
        return false;
    }
    if (requiredBaseReg >= 0 && baseReg != requiredBaseReg) return false;
    if (insn.disp < minDisp || insn.disp >= maxDisp) return false;
    dispOut = insn.disp;
    return true;
}

}  // namespace x64
