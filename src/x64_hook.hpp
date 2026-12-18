#pragma once
// Minimal x86-64 inline hook engine: 5-byte rel32 jump -> near relay/trampoline pool,
// RIP/branch relocation, and 8-byte atomic entry patching.

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <vector>

#include "x64_disasm.hpp"

namespace x64hook {

struct HookEntry {
    uint8_t* target = nullptr;
    uint8_t origBytes[5] = {};
};

class HookManager {
public:
    ~HookManager() { UninstallAll(); }

    // Allocates an executable 64KB pool within +/-1.75GB of moduleBase for E9 rel32 reachability.
    bool InitNear(void* moduleBase) {
        if (pool_) return true;
        auto base = reinterpret_cast<uintptr_t>(moduleBase);
        constexpr uintptr_t kStep = 0x10000;
        constexpr uintptr_t kMaxDist = 0x70000000;

        for (int dir : {-1, 1}) {
            for (uintptr_t off = kStep; off < kMaxDist; off += kStep) {
                uintptr_t cand = (dir < 0) ? (base > off ? base - off : 0) : (base + off);
                if (cand < 0x10000) break;
                MEMORY_BASIC_INFORMATION mbi = {};
                if (!VirtualQuery(reinterpret_cast<void*>(cand), &mbi, sizeof(mbi))) break;
                if (mbi.State == MEM_FREE && mbi.RegionSize >= kPoolSize) {
                    uintptr_t aligned = (reinterpret_cast<uintptr_t>(mbi.BaseAddress) + 0xFFFF) & ~uintptr_t(0xFFFF);
                    if (aligned + kPoolSize <= reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize) {
                        int64_t dist = static_cast<int64_t>(aligned) - static_cast<int64_t>(base);
                        if (dist > -0x78000000LL && dist < 0x78000000LL) {
                            void* mem = VirtualAlloc(
                                reinterpret_cast<void*>(aligned), kPoolSize,
                                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                            if (mem) {
                                pool_ = static_cast<uint8_t*>(mem);
                                poolUsed_ = 0;
                                return true;
                            }
                        }
                    }
                }
                if (dir > 0 && mbi.RegionSize > kStep) {
                    off += (mbi.RegionSize - kStep) & ~(kStep - 1);
                }
            }
        }
        return false;
    }

    static bool VerifyHookablePrologue(const void* targetAddr, size_t* outStolenLen = nullptr) {
        if (!targetAddr) return false;
        const auto* target = static_cast<const uint8_t*>(targetAddr);
        uint8_t scratch[kTrampCap] = {};
        size_t stolen = 0;
        size_t trampPos = 0;
        if (!BuildRelocatedPrologue(target, target + 0x100000, scratch, trampPos, kTrampBodyCap, stolen)) {
            return false;
        }
        if (outStolenLen) *outStolenLen = stolen;
        return true;
    }

    template <typename FnPtr>
    bool Install(void* targetAddr, FnPtr detourFn, FnPtr* outOrig) {
        static_assert(sizeof(FnPtr) == sizeof(void*), "Function pointer must be pointer-sized");
        return InstallRaw(targetAddr, reinterpret_cast<void*>(detourFn), outOrig);
    }

    bool InstallRaw(void* targetAddr, void* detourAddr, void* outOrigSlot) {
        if (!targetAddr || !detourAddr || !outOrigSlot) return false;
        if (!pool_ && !InitNear(targetAddr)) return false;

        auto* target = static_cast<uint8_t*>(targetAddr);

        for (const auto& e : entries_) {
            if (e.target == target) return false;
        }

        if (poolUsed_ + kSlotSize > kPoolSize) return false;

        uint8_t* slot = pool_ + poolUsed_;
        uint8_t* relay = slot;
        uint8_t* tramp = slot + kRelaySize;

        int64_t relToRelay = reinterpret_cast<intptr_t>(relay) - (reinterpret_cast<intptr_t>(target) + 5);
        if (relToRelay < INT32_MIN || relToRelay > INT32_MAX) return false;

        size_t stolen = 0;
        size_t trampPos = 0;
        if (!BuildRelocatedPrologue(target, tramp, tramp, trampPos, kTrampBodyCap, stolen)) {
            return false;
        }

        WriteAbsJmp(tramp + trampPos, target + stolen);
        WriteAbsJmp(relay, detourAddr);

        // Publish trampoline pointer before atomically patching the entry point.
        HookEntry entry;
        entry.target = target;
        std::memcpy(entry.origBytes, target, sizeof(entry.origBytes));
        void* trampPtr = tramp;
        std::memcpy(outOrigSlot, &trampPtr, sizeof(trampPtr));
        std::atomic_thread_fence(std::memory_order_release);

        DWORD oldProt = 0;
        if (!VirtualProtect(target, 16, PAGE_EXECUTE_READWRITE, &oldProt)) {
            void* nullPtr = nullptr;
            std::memcpy(outOrigSlot, &nullPtr, sizeof(nullPtr));
            return false;
        }

        uint8_t patch8[8];
        std::memcpy(patch8, target, 8);
        patch8[0] = 0xE9;
        int32_t rel32 = static_cast<int32_t>(relToRelay);
        std::memcpy(patch8 + 1, &rel32, 4);

        LONG64 newQword = 0;
        std::memcpy(&newQword, patch8, 8);
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(target), newQword);

        DWORD dummy = 0;
        VirtualProtect(target, 16, oldProt, &dummy);
        FlushInstructionCache(GetCurrentProcess(), target, 16);
        FlushInstructionCache(GetCurrentProcess(), slot, kSlotSize);

        poolUsed_ += kSlotSize;
        entries_.push_back(entry);
        return true;
    }

    void UninstallAll() {
        for (auto it = entries_.rbegin(); it != entries_.rend(); ++it) {
            if (!it->target) continue;
            DWORD oldProt = 0;
            if (VirtualProtect(it->target, 16, PAGE_EXECUTE_READWRITE, &oldProt)) {
                uint8_t restore8[8];
                std::memcpy(restore8, it->target, 8);
                std::memcpy(restore8, it->origBytes, sizeof(it->origBytes));
                LONG64 origQword = 0;
                std::memcpy(&origQword, restore8, 8);
                InterlockedExchange64(reinterpret_cast<volatile LONG64*>(it->target), origQword);
                DWORD dummy = 0;
                VirtualProtect(it->target, 16, oldProt, &dummy);
                FlushInstructionCache(GetCurrentProcess(), it->target, 16);
            }
        }
        entries_.clear();
        // Intentionally leak pool_ until process exit in case another thread is still in a trampoline.
    }

private:
    static constexpr size_t kPoolSize = 0x10000;
    static constexpr size_t kAbsJmpSize = 14;
    static constexpr size_t kRelaySize = 16;
    static constexpr size_t kTrampCap = 112;
    static constexpr size_t kTrampBodyCap = 96;
    static constexpr size_t kSlotSize = kRelaySize + kTrampCap;
    static constexpr size_t kMaxStolenLen = 16;
    static_assert(kRelaySize >= kAbsJmpSize, "Relay must hold 14B abs jmp");
    static_assert(kTrampBodyCap + kAbsJmpSize <= kTrampCap, "Trampoline must fit body plus tail abs jmp");
    static_assert(kSlotSize == 128 && (kPoolSize % kSlotSize) == 0, "Slot size must divide pool cleanly");
    uint8_t* pool_ = nullptr;
    size_t poolUsed_ = 0;
    std::vector<HookEntry> entries_;

    static void WriteAbsJmp(uint8_t* dst, const void* addr) {
        dst[0] = 0xFF;
        dst[1] = 0x25;
        dst[2] = 0x00;
        dst[3] = 0x00;
        dst[4] = 0x00;
        dst[5] = 0x00;
        uint64_t p = reinterpret_cast<uint64_t>(addr);
        std::memcpy(dst + 6, &p, 8);
    }

    static bool BuildRelocatedPrologue(
        const uint8_t* target, const uint8_t* trampVirtBase,
        uint8_t* dstBuf, size_t& dstPos, size_t dstCap, size_t& outStolen) {
        size_t stolen = 0;
        while (stolen < 5) {
            x64::Insn insn;
            if (!x64::Decode(target + stolen, 15, insn) || insn.length == 0) return false;
            if (stolen + insn.length > kMaxStolenLen) return false;
            if (!RelocateInstructionWithBase(
                    target + stolen, trampVirtBase + dstPos, insn, dstBuf, dstPos, dstCap)) {
                return false;
            }
            stolen += insn.length;
        }
        outStolen = stolen;
        return true;
    }

    static bool RelocateInstructionWithBase(
        const uint8_t* src, const uint8_t* dstVirt, const x64::Insn& insn,
        uint8_t* dstBuf, size_t& dstPos, size_t dstCap) {
        uint8_t* dst = dstBuf + dstPos;

        if (insn.isRipRelative && insn.dispSize == 4) {
            if (dstPos + insn.length > dstCap) return false;
            std::memcpy(dst, src, insn.length);
            intptr_t absTarget = reinterpret_cast<intptr_t>(src + insn.length) + insn.disp;
            int64_t newDisp = absTarget - reinterpret_cast<intptr_t>(dstVirt + insn.length);
            if (newDisp < INT32_MIN || newDisp > INT32_MAX) return false;
            int32_t d32 = static_cast<int32_t>(newDisp);
            std::memcpy(dst + insn.dispOffset, &d32, 4);
            dstPos += insn.length;
            return true;
        }

        if (insn.map == 0 && (insn.opcode == 0xE8 || insn.opcode == 0xE9) && insn.length == 5) {
            if (dstPos + 5 > dstCap) return false;
            int32_t oldRel = 0;
            std::memcpy(&oldRel, src + 1, 4);
            intptr_t absTarget = reinterpret_cast<intptr_t>(src + 5) + oldRel;
            int64_t newRel = absTarget - reinterpret_cast<intptr_t>(dstVirt + 5);
            if (newRel < INT32_MIN || newRel > INT32_MAX) return false;
            dst[0] = insn.opcode;
            int32_t r32 = static_cast<int32_t>(newRel);
            std::memcpy(dst + 1, &r32, 4);
            dstPos += 5;
            return true;
        }

        if (insn.map == 0 && insn.opcode == 0xEB && insn.length == 2) {
            if (dstPos + 5 > dstCap) return false;
            intptr_t absTarget = reinterpret_cast<intptr_t>(src + 2) + static_cast<int8_t>(src[1]);
            int64_t newRel = absTarget - reinterpret_cast<intptr_t>(dstVirt + 5);
            if (newRel < INT32_MIN || newRel > INT32_MAX) return false;
            dst[0] = 0xE9;
            int32_t r32 = static_cast<int32_t>(newRel);
            std::memcpy(dst + 1, &r32, 4);
            dstPos += 5;
            return true;
        }

        if (insn.map == 0 && insn.opcode >= 0x70 && insn.opcode <= 0x7F && insn.length == 2) {
            if (dstPos + 6 > dstCap) return false;
            intptr_t absTarget = reinterpret_cast<intptr_t>(src + 2) + static_cast<int8_t>(src[1]);
            int64_t newRel = absTarget - reinterpret_cast<intptr_t>(dstVirt + 6);
            if (newRel < INT32_MIN || newRel > INT32_MAX) return false;
            dst[0] = 0x0F;
            dst[1] = static_cast<uint8_t>(0x80 + (insn.opcode - 0x70));
            int32_t r32 = static_cast<int32_t>(newRel);
            std::memcpy(dst + 2, &r32, 4);
            dstPos += 6;
            return true;
        }

        if (insn.map == 1 && insn.opcode >= 0x80 && insn.opcode <= 0x8F && insn.length == 6) {
            if (dstPos + 6 > dstCap) return false;
            int32_t oldRel = 0;
            std::memcpy(&oldRel, src + 2, 4);
            intptr_t absTarget = reinterpret_cast<intptr_t>(src + 6) + oldRel;
            int64_t newRel = absTarget - reinterpret_cast<intptr_t>(dstVirt + 6);
            if (newRel < INT32_MIN || newRel > INT32_MAX) return false;
            dst[0] = 0x0F;
            dst[1] = insn.opcode;
            int32_t r32 = static_cast<int32_t>(newRel);
            std::memcpy(dst + 2, &r32, 4);
            dstPos += 6;
            return true;
        }

        if (dstPos + insn.length > dstCap) return false;
        std::memcpy(dst, src, insn.length);
        dstPos += insn.length;
        return true;
    }
};

}  // namespace x64hook
