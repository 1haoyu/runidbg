// Thin C++17 ABI shim around QBDI v0.12+ AArch64 API for runidbg-zygisk.
// Compiled directly against <QBDI.h> so Rust never depends on fragile QBDI struct offsets,
// with zero-copy GPR forwarding, C++-side post-cutoff fast-skip, and zero-alloc mem-CB short-circuit.

#include <QBDI.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <sys/mman.h>
#include <type_traits>
#include <unistd.h>

static_assert(std::is_same_v<QBDI::rword, uint64_t>, "expected 64-bit uint64_t QBDI::rword");
static_assert(std::is_standard_layout_v<QBDI::GPRState> &&
                  std::is_trivially_copyable_v<QBDI::GPRState>,
              "GPRState must be standard-layout and trivially copyable");
static_assert(alignof(QBDI::GPRState) >= alignof(uint64_t), "GPRState alignment < 8");
static_assert(std::is_standard_layout_v<QBDI::FPRState> &&
                  std::is_trivially_copyable_v<QBDI::FPRState>,
              "FPRState must be standard-layout and trivially copyable");
#define RUNIDBG_ASSERT_GPR_OFF(field, idx) \
    static_assert(offsetof(QBDI::GPRState, field) == (idx) * sizeof(uint64_t), \
                  "unexpected GPRState::" #field " offset")
RUNIDBG_ASSERT_GPR_OFF(x0, 0);
RUNIDBG_ASSERT_GPR_OFF(x1, 1);
RUNIDBG_ASSERT_GPR_OFF(x2, 2);
RUNIDBG_ASSERT_GPR_OFF(x3, 3);
RUNIDBG_ASSERT_GPR_OFF(x4, 4);
RUNIDBG_ASSERT_GPR_OFF(x5, 5);
RUNIDBG_ASSERT_GPR_OFF(x6, 6);
RUNIDBG_ASSERT_GPR_OFF(x7, 7);
RUNIDBG_ASSERT_GPR_OFF(x8, 8);
RUNIDBG_ASSERT_GPR_OFF(x9, 9);
RUNIDBG_ASSERT_GPR_OFF(x10, 10);
RUNIDBG_ASSERT_GPR_OFF(x11, 11);
RUNIDBG_ASSERT_GPR_OFF(x12, 12);
RUNIDBG_ASSERT_GPR_OFF(x13, 13);
RUNIDBG_ASSERT_GPR_OFF(x14, 14);
RUNIDBG_ASSERT_GPR_OFF(x15, 15);
RUNIDBG_ASSERT_GPR_OFF(x16, 16);
RUNIDBG_ASSERT_GPR_OFF(x17, 17);
RUNIDBG_ASSERT_GPR_OFF(x18, 18);
RUNIDBG_ASSERT_GPR_OFF(x19, 19);
RUNIDBG_ASSERT_GPR_OFF(x20, 20);
RUNIDBG_ASSERT_GPR_OFF(x21, 21);
RUNIDBG_ASSERT_GPR_OFF(x22, 22);
RUNIDBG_ASSERT_GPR_OFF(x23, 23);
RUNIDBG_ASSERT_GPR_OFF(x24, 24);
RUNIDBG_ASSERT_GPR_OFF(x25, 25);
RUNIDBG_ASSERT_GPR_OFF(x26, 26);
RUNIDBG_ASSERT_GPR_OFF(x27, 27);
RUNIDBG_ASSERT_GPR_OFF(x28, 28);
RUNIDBG_ASSERT_GPR_OFF(x29, 29);
RUNIDBG_ASSERT_GPR_OFF(lr, 30);
RUNIDBG_ASSERT_GPR_OFF(sp, 31);
#undef RUNIDBG_ASSERT_GPR_OFF
static_assert(offsetof(QBDI::FPRState, v0) == 0, "unexpected FPRState::v0 offset");
static_assert(offsetof(QBDI::FPRState, v31) == 31 * 16,
              "unexpected FPRState::v31 offset");

#if defined(__ANDROID__)
#include <atomic>
#include <mutex>

using AnonMmapTrackFn = void (*)(uint64_t, size_t) noexcept;
static std::atomic<AnonMmapTrackFn> g_stealth_on_anon_mmap{nullptr};
static std::atomic<AnonMmapTrackFn> g_stealth_on_anon_munmap{nullptr};
static std::mutex g_mmap_wrap_mu;
static thread_local bool g_in_mmap_wrap = false;

struct MmapWrapGuard {
    bool entered = false;
    MmapWrapGuard() noexcept {
        if (!g_in_mmap_wrap) {
            g_in_mmap_wrap = true;
            entered = true;
        }
    }
    ~MmapWrapGuard() noexcept {
        if (entered) {
            g_in_mmap_wrap = false;
        }
    }
};

extern "C" {
void* __real_mmap(void* addr, size_t length, int prot, int flags, int fd, off_t offset);
int __real_munmap(void* addr, size_t length);

__attribute__((visibility("hidden"))) void runidbg_qbdi_set_mmap_tracker(
    AnonMmapTrackFn on_mmap, AnonMmapTrackFn on_munmap) noexcept {
    g_stealth_on_anon_mmap.store(on_mmap, std::memory_order_release);
    g_stealth_on_anon_munmap.store(on_munmap, std::memory_order_release);
}

// Wrap mmap/munmap ONLY within librunidbg_zygisk.so (via -Wl,--wrap=mmap -Wl,--wrap=munmap)
// so QBDI's internal anonymous ExecBlock JIT pools are automatically tracked for Stealth /proc/self/maps.
// Serialized with g_mmap_wrap_mu to eliminate VA-reuse race between __real_munmap and untrack.
__attribute__((visibility("hidden"))) void* __wrap_mmap(
    void* addr, size_t length, int prot, int flags, int fd, off_t offset) noexcept {
    MmapWrapGuard guard;
    if (!guard.entered) {
        return __real_mmap(addr, length, prot, flags, fd, offset);
    }
    if ((flags & MAP_ANONYMOUS) != 0 && length > 0) {
        if (auto fn = g_stealth_on_anon_mmap.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lk(g_mmap_wrap_mu);
            void* res = __real_mmap(addr, length, prot, flags, fd, offset);
            if (res != MAP_FAILED && res != nullptr) {
                fn(static_cast<uint64_t>(reinterpret_cast<uintptr_t>(res)), length);
            }
            return res;
        }
    }
    return __real_mmap(addr, length, prot, flags, fd, offset);
}

__attribute__((visibility("hidden"))) int __wrap_munmap(void* addr, size_t length) noexcept {
    MmapWrapGuard guard;
    if (!guard.entered) {
        return __real_munmap(addr, length);
    }
    if (addr != nullptr && length > 0) {
        if (auto fn = g_stealth_on_anon_munmap.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lk(g_mmap_wrap_mu);
            int rc = __real_munmap(addr, length);
            if (rc == 0) {
                fn(static_cast<uint64_t>(reinterpret_cast<uintptr_t>(addr)), length);
            }
            return rc;
        }
    }
    return __real_munmap(addr, length);
}
}  // extern "C"
#endif

static inline uint32_t read_host_fpcr() noexcept {
#if defined(__aarch64__)
    uint64_t val = 0;
    __asm__ volatile("mrs %0, fpcr" : "=r"(val));
    return static_cast<uint32_t>(val);
#else
    return 0;
#endif
}

struct GuardedRegion {
    uint8_t* mmap_base = nullptr;
    size_t mmap_len = 0;
    uint64_t usable_start = 0;
    uint64_t usable_end = 0;

    bool allocate(size_t requested_size) noexcept {
        long raw_ps = ::sysconf(_SC_PAGESIZE);
        size_t page_size = (raw_ps > 0) ? static_cast<size_t>(raw_ps) : 4096u;
        size_t eff_size = (requested_size < page_size) ? page_size : requested_size;
        size_t aligned = (eff_size + page_size - 1u) & ~(page_size - 1u);
        // 首尾双 PROT_NONE 警戒页：防上下溢栈，同时阻断 Linux 内核 vma_merge() 吞并相邻宿主 rw-p VMA
        size_t total_len = aligned + 2u * page_size;
        void* mapped = ::mmap(nullptr, total_len, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mapped == MAP_FAILED || mapped == nullptr) {
            return false;
        }
        uint8_t* base_ptr = static_cast<uint8_t*>(mapped);
        if (::mprotect(base_ptr, page_size, PROT_NONE) != 0 ||
            ::mprotect(base_ptr + page_size + aligned, page_size, PROT_NONE) != 0) {
            ::munmap(mapped, total_len);
            return false;
        }
        mmap_base = base_ptr;
        mmap_len = total_len;
        uint64_t start_va = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(base_ptr));
        usable_start = start_va + static_cast<uint64_t>(page_size);
        usable_end = usable_start + static_cast<uint64_t>(aligned);
        return true;
    }

    void release() noexcept {
        if (mmap_base != nullptr && mmap_len > 0) {
            ::munmap(mmap_base, mmap_len);
            mmap_base = nullptr;
            mmap_len = 0;
            usable_start = 0;
            usable_end = 0;
        }
    }

    uint64_t mmap_start_va() const noexcept {
        return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mmap_base));
    }

    uint64_t mmap_end_va() const noexcept {
        return mmap_start_va() + static_cast<uint64_t>(mmap_len);
    }
};

extern "C" {

struct RunidbgQbdiContext {
    uint64_t x[31];     // X0..X29, LR(X30)
    uint64_t sp;        // SP
    uint64_t nzcv;      // NZCV
    uint64_t q[32][2];  // V0..V31 (little-endian [lo, hi])
};

// Return code bitfield from on_preinst:
//   bits [1:0]: action (0 = CONTINUE, 1 = BREAK_TO_VM, 2 = STOP)
//   bit  2 (4): SKIP_MEM — skip shim_mem_cb for this instruction (avoids getInstMemoryAccess vector alloc)
//   bit  3 (8): STOP_TRACING — disable tracing in C++ (fast-skip future non-SVC/non-bbox instructions)
struct RunidbgQbdiCallbacks {
    int32_t (*on_preinst)(uint64_t pc, uint32_t opcode, const uint64_t* regs32,
                          uint64_t* inout_pc, uint64_t* inout_x0, void* user_data);
    // access_type bitmask: 1 = READ, 2 = WRITE, 3 = READ_WRITE.
    void (*on_mem_access)(uint8_t access_type, uint64_t addr, uint16_t size,
                          uint64_t value, uint8_t unknown_val, void* user_data);
    // Zero-copy transfer callback: CALL passes (x0, x1, x2, lr); RETURN passes (x0, 0, 0, 0).
    void (*on_exec_transfer)(uint8_t is_call, uint64_t target_pc,
                             uint64_t x0, uint64_t x1, uint64_t x2, uint64_t lr,
                             void* user_data);
    void* user_data;
    uint64_t fb_min;
    uint64_t fb_max;
    uint64_t target_bloom0;
    uint64_t target_bloom1;
    uint8_t has_svc_handler;
};

struct RunidbgQbdiVmInfo {
    uint64_t stack_mmap_base;
    uint64_t stack_mmap_end;
    uint64_t stack_usable_start;
    uint64_t stack_usable_top;
    uint64_t scs_mmap_base;
    uint64_t scs_mmap_end;
    uint64_t scs_usable_base;
};

struct RunidbgQbdiVm {
    std::unique_ptr<QBDI::VM> vm;
    GuardedRegion stack_region;
    GuardedRegion scs_region;
    uint32_t stack_size = 0;
    uint8_t record_mem = 0;
    uint8_t hook_transfers = 0;
    uint8_t tracing_active = 0;
    uint8_t skip_current_mem = 0;
    RunidbgQbdiCallbacks active_cbs{};

    ~RunidbgQbdiVm() noexcept {
        active_cbs = RunidbgQbdiCallbacks{};
        vm.reset();
        scs_region.release();
        stack_region.release();
    }
};

static constexpr uint32_t kArm64Svc0Opcode = 0xD4000001u;
static constexpr int32_t kFlagSkipMem = 1 << 2;
static constexpr int32_t kFlagStopTracing = 1 << 3;

static QBDI::VMAction shim_preinst_cb(QBDI::VMInstanceRef /*vm*/,
                                      QBDI::GPRState* gpr,
                                      QBDI::FPRState* /*fpr*/,
                                      void* data) noexcept {
    auto* wrap = static_cast<RunidbgQbdiVm*>(data);
    auto fn = wrap->active_cbs.on_preinst;
    if (!fn) {
        wrap->skip_current_mem = 1;
        return QBDI::CONTINUE;
    }

    uint64_t pc = static_cast<uint64_t>(gpr->pc);
    uint32_t opcode = 0;
    if (pc != 0 && (pc & 3u) == 0) {
        std::memcpy(&opcode, reinterpret_cast<const void*>(static_cast<uintptr_t>(pc)),
                    sizeof(opcode));
    }

    // max_insns 截断后的 C++ 侧极速短路：非 SVC #0、不在回退跳板区间、且未命中双 64-bit
    // target_pc Bloom 位图时免跨 FFI 直接放行（多分散 Hook 下仍能拦截 >93% 普通指令）！
    if (!wrap->tracing_active) {
        bool in_fb = (pc >= wrap->active_cbs.fb_min && pc < wrap->active_cbs.fb_max);
        if (!in_fb) {
            uint64_t canonical = pc & 0x00FFFFFFFFFFFFFFULL;
            uint64_t b0 = 1ULL << ((canonical >> 2) & 63u);
            uint64_t b1 = 1ULL << (((canonical >> 8) ^ (canonical >> 14)) & 63u);
            bool maybe_target =
                ((wrap->active_cbs.target_bloom0 & b0) != 0) &&
                ((wrap->active_cbs.target_bloom1 & b1) != 0);
            if (!maybe_target) {
                if (!wrap->active_cbs.has_svc_handler || opcode != kArm64Svc0Opcode) {
                    wrap->skip_current_mem = 1;
                    return QBDI::CONTINUE;
                }
            }
        }
    }

    // 从完整结构体指针推导只读视图（与 QBDI_GPR_GET 一致，规避子对象边界 UB/object-size 告警）
    const uint64_t* regs32 = reinterpret_cast<const uint64_t*>(gpr);

    uint64_t inout_pc = pc;
    uint64_t inout_x0 = static_cast<uint64_t>(gpr->x0);
    int32_t raw = fn(pc, opcode, regs32, &inout_pc, &inout_x0,
                     wrap->active_cbs.user_data);

    wrap->skip_current_mem = (raw & kFlagSkipMem) ? 1u : 0u;
    if (raw & kFlagStopTracing) {
        wrap->tracing_active = 0u;
    }

    int32_t act = raw & 3;
    if (act == 1) {
        gpr->x0 = static_cast<QBDI::rword>(inout_x0);
        gpr->pc = static_cast<QBDI::rword>(inout_pc);
        return QBDI::BREAK_TO_VM;
    }
    if (act == 2) {
        gpr->x0 = static_cast<QBDI::rword>(inout_x0);
        return QBDI::STOP;
    }
    return QBDI::CONTINUE;
}

static QBDI::VMAction shim_mem_cb(QBDI::VMInstanceRef vm,
                                  QBDI::GPRState* /*gpr*/,
                                  QBDI::FPRState* /*fpr*/,
                                  void* data) noexcept {
    auto* wrap = static_cast<RunidbgQbdiVm*>(data);
    auto fn = wrap->active_cbs.on_mem_access;
    // C++ 侧前置短路：不录制或当前指令被抑制时完全跳过 getInstMemoryAccess() 的 std::vector 堆分配！
    if (!wrap->tracing_active || wrap->skip_current_mem || !fn) {
        return QBDI::CONTINUE;
    }
    const auto accesses = vm->getInstMemoryAccess();
    for (const auto& ma : accesses) {
        if ((ma.flags & QBDI::MEMORY_UNKNOWN_SIZE) != 0 || ma.size == 0) {
            continue;
        }
        uint8_t access_type = 0;
        if ((ma.type & QBDI::MEMORY_READ) != 0) {
            access_type |= 1u;
        }
        if ((ma.type & QBDI::MEMORY_WRITE) != 0) {
            access_type |= 2u;
        }
        if (access_type == 0) {
            continue;
        }
        uint8_t unknown_val = (ma.flags & QBDI::MEMORY_UNKNOWN_VALUE) != 0 ? 1u : 0u;
        fn(access_type, static_cast<uint64_t>(ma.accessAddress), ma.size,
           static_cast<uint64_t>(ma.value), unknown_val, wrap->active_cbs.user_data);
    }
    return QBDI::CONTINUE;
}

static QBDI::VMAction shim_transfer_cb(QBDI::VMInstanceRef /*vm*/,
                                       const QBDI::VMState* vm_state,
                                       QBDI::GPRState* gpr,
                                       QBDI::FPRState* /*fpr*/,
                                       void* data) noexcept {
    auto* wrap = static_cast<RunidbgQbdiVm*>(data);
    auto fn = wrap->active_cbs.on_exec_transfer;
    if (!fn || !vm_state) {
        return QBDI::CONTINUE;
    }
    if ((vm_state->event & QBDI::EXEC_TRANSFER_CALL) != 0) {
        fn(1, static_cast<uint64_t>(vm_state->basicBlockStart),
           static_cast<uint64_t>(gpr->x0), static_cast<uint64_t>(gpr->x1),
           static_cast<uint64_t>(gpr->x2), static_cast<uint64_t>(gpr->lr),
           wrap->active_cbs.user_data);
    }
    if ((vm_state->event & QBDI::EXEC_TRANSFER_RETURN) != 0) {
        fn(0, static_cast<uint64_t>(gpr->pc),
           static_cast<uint64_t>(gpr->x0), 0, 0, 0,
           wrap->active_cbs.user_data);
    }
    return QBDI::CONTINUE;
}

RunidbgQbdiVm* runidbg_qbdi_vm_create(uint32_t stack_size,
                                      uint32_t scs_size,
                                      uint8_t record_mem,
                                      uint8_t hook_transfers,
                                      uint8_t enable_bti,
                                      uint8_t bypass_pauth,
                                      RunidbgQbdiVmInfo* out_info) noexcept {
    try {
        QBDI::Options opts = QBDI::NO_OPT;
        if (enable_bti != 0) {
            opts |= QBDI::OPT_ENABLE_BTI;
        }
        if (bypass_pauth != 0) {
            opts |= QBDI::OPT_BYPASS_PAUTH;
        }

        auto wrap = std::make_unique<RunidbgQbdiVm>();
        wrap->vm = std::make_unique<QBDI::VM>("", std::vector<std::string>{}, opts);
        wrap->stack_size = stack_size;
        wrap->record_mem = record_mem;
        wrap->hook_transfers = hook_transfers;

        if (!wrap->stack_region.allocate(stack_size)) {
            return nullptr;
        }
        if (scs_size > 0 && !wrap->scs_region.allocate(scs_size)) {
            return nullptr;
        }

        uint64_t usable_top = wrap->stack_region.usable_end & ~static_cast<uint64_t>(15u);
        wrap->vm->getGPRState()->sp = static_cast<QBDI::rword>(usable_top);

        if (out_info) {
            out_info->stack_mmap_base = wrap->stack_region.mmap_start_va();
            out_info->stack_mmap_end = wrap->stack_region.mmap_end_va();
            out_info->stack_usable_start = wrap->stack_region.usable_start;
            out_info->stack_usable_top = usable_top;
            out_info->scs_mmap_base = wrap->scs_region.mmap_start_va();
            out_info->scs_mmap_end = wrap->scs_region.mmap_end_va();
            out_info->scs_usable_base = wrap->scs_region.usable_start;
        }

        // Register persistent callbacks ONCE so JIT code cache survives across calls.
        if (wrap->vm->addCodeCB(QBDI::PREINST, shim_preinst_cb, wrap.get()) ==
            QBDI::INVALID_EVENTID) {
            return nullptr;
        }
        if (record_mem != 0) {
            wrap->vm->recordMemoryAccess(QBDI::MEMORY_READ_WRITE);
            if (wrap->vm->addMemAccessCB(QBDI::MEMORY_READ_WRITE, shim_mem_cb,
                                         wrap.get()) == QBDI::INVALID_EVENTID) {
                return nullptr;
            }
        }
        if (hook_transfers != 0) {
            if (wrap->vm->addVMEventCB(
                    QBDI::EXEC_TRANSFER_CALL | QBDI::EXEC_TRANSFER_RETURN,
                    shim_transfer_cb, wrap.get()) == QBDI::INVALID_EVENTID) {
                return nullptr;
            }
        }
        return wrap.release();
    } catch (...) {
        return nullptr;
    }
}

void runidbg_qbdi_vm_destroy(RunidbgQbdiVm* wrap) noexcept {
    if (!wrap) {
        return;
    }
    try {
        delete wrap;
    } catch (...) {
    }
}

void runidbg_qbdi_vm_set_ranges(RunidbgQbdiVm* wrap,
                                const uint64_t* starts,
                                const uint64_t* ends,
                                size_t count) noexcept {
    if (!wrap || !wrap->vm) {
        return;
    }
    try {
        wrap->vm->removeAllInstrumentedRanges();
        // 同步清空过期 ExecBlock 缓存，防止模块 dlclose/dlopen 复用地址或卸载 Hook 后执行陈旧机器码
        wrap->vm->clearAllCache();
        for (size_t i = 0; i < count; ++i) {
            if (starts[i] < ends[i]) {
                wrap->vm->addInstrumentedRange(static_cast<QBDI::rword>(starts[i]),
                                               static_cast<QBDI::rword>(ends[i]));
            }
        }
    } catch (...) {
    }
}

void runidbg_qbdi_vm_clear_cache(RunidbgQbdiVm* wrap,
                                 uint64_t start,
                                 uint64_t end) noexcept {
    if (!wrap || !wrap->vm) {
        return;
    }
    try {
        if (start < end) {
            wrap->vm->clearCache(static_cast<QBDI::rword>(start),
                                 static_cast<QBDI::rword>(end));
        } else {
            wrap->vm->clearAllCache();
        }
    } catch (...) {
    }
}

uint8_t runidbg_qbdi_vm_run(RunidbgQbdiVm* wrap,
                            uint64_t start_pc,
                            uint64_t stop_pc,
                            RunidbgQbdiContext* io_ctx,
                            const RunidbgQbdiCallbacks* cbs) noexcept {
    if (!wrap || !wrap->vm || !io_ctx || !cbs) {
        return 0;
    }
    try {
        QBDI::GPRState gpr = *wrap->vm->getGPRState();
        std::memcpy(static_cast<void*>(&gpr), io_ctx->x, sizeof(io_ctx->x));
        gpr.lr = static_cast<QBDI::rword>(stop_pc);
        gpr.sp = static_cast<QBDI::rword>(io_ctx->sp);
        gpr.nzcv = static_cast<QBDI::rword>(io_ctx->nzcv);
        gpr.pc = static_cast<QBDI::rword>(start_pc);
        gpr.localMonitor.addr = 0;
        gpr.localMonitor.enable = 0;
        wrap->vm->setGPRState(&gpr);

        QBDI::FPRState fpr = *wrap->vm->getFPRState();
        std::memcpy(static_cast<void*>(&fpr), io_ctx->q, sizeof(io_ctx->q));
        fpr.fpcr = read_host_fpcr();
        fpr.fpsr = 0;
        wrap->vm->setFPRState(&fpr);

        wrap->active_cbs = *cbs;
        wrap->tracing_active = 1u;
        wrap->skip_current_mem = 0u;
        bool ok = wrap->vm->run(static_cast<QBDI::rword>(start_pc),
                                static_cast<QBDI::rword>(stop_pc));
        wrap->active_cbs = RunidbgQbdiCallbacks{};
        wrap->tracing_active = 0u;
        wrap->skip_current_mem = 0u;

        const QBDI::GPRState* out_gpr = wrap->vm->getGPRState();
        std::memcpy(io_ctx->x, static_cast<const void*>(out_gpr), sizeof(io_ctx->x));
        io_ctx->sp = static_cast<uint64_t>(out_gpr->sp);
        io_ctx->nzcv = static_cast<uint64_t>(out_gpr->nzcv);

        const QBDI::FPRState* out_fpr = wrap->vm->getFPRState();
        std::memcpy(io_ctx->q, static_cast<const void*>(out_fpr), sizeof(io_ctx->q));

        return ok ? 1 : 0;
    } catch (...) {
        wrap->active_cbs = RunidbgQbdiCallbacks{};
        wrap->tracing_active = 0u;
        wrap->skip_current_mem = 0u;
        return 0;
    }
}

}  // extern "C"
