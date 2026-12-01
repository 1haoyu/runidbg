//! 纯 Rust ARM64 汇编跳板：Inline Hook 入口保存/恢复 + 原生函数逃逸调用桥
//!
//! 设计原则：
//! 1. 零 C/C++ 外部汇编文件，完全使用 `core::arch::global_asm!`；
//! 2. 严格遵守 AAPCS64（含 `X8` 间接大结构体返回指针、`Q0..Q7` 浮点/NEON 参数与返回值、
//!    最多 256 字节栈参数传递、以及绝不破坏 Android `X18` ShadowCallStack 平台寄存器）；
//! 3. `runidbg_hook_common_trampoline` 采用 **零栈帧尾跳转回退协议**：
//!    - 若 Rust 分发器 `runidbg_hook_dispatch` 返回 `0`：表示 Unicorn 模拟已完成，恢复修改后的返回值并 `ret`；
//!    - 若返回非 `0`（回退跳板地址）：恢复全部原始寄存器与原始 `SP`，执行 `br x16` 无缝直通原函数！

use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::ptr;
#[cfg(target_arch = "aarch64")]
use std::sync::OnceLock;

/// Inline Hook 入口保存的完整宿主 ARM64 现场（固定 816 字节，16 字节对齐）
#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
pub struct SavedNativeContext {
    /// 通用寄存器 X0..X30（offset 0..248）
    pub x: [u64; 31],
    /// 进入跳板前的原始 SP（offset 248）
    pub sp: u64,
    /// 条件标志位 NZCV（offset 256）
    pub nzcv: u64,
    /// 16 字节对齐填充（offset 264）
    pub _pad0: u64,
    /// 128-bit NEON/FP 寄存器 Q0..Q31（offset 272..784，每个 16 字节，小端 [lo, hi]）
    pub q: [[u64; 2]; 32],
    /// Per-hook Stub 传入的 Hook ID（offset 784）
    pub hook_id: u64,
    /// 目标函数原始入口 PC（由分发器按 hook_id 填充，offset 792）
    pub target_pc: u64,
    /// 宿主线程 TLS 指针 `TPIDR_EL0`（offset 800）
    pub tpidr_el0: u64,
    /// 宿主只读 TLS 指针 `TPIDRRO_EL0`（macOS TLS，offset 808）
    pub tpidrro_el0: u64,
}

const _: () = {
    assert!(size_of::<SavedNativeContext>() == 816);
    assert!(offset_of!(SavedNativeContext, x) == 0);
    assert!(offset_of!(SavedNativeContext, sp) == 248);
    assert!(offset_of!(SavedNativeContext, nzcv) == 256);
    assert!(offset_of!(SavedNativeContext, q) == 272);
    assert!(offset_of!(SavedNativeContext, hook_id) == 784);
    assert!(offset_of!(SavedNativeContext, target_pc) == 792);
    assert!(offset_of!(SavedNativeContext, tpidr_el0) == 800);
    assert!(offset_of!(SavedNativeContext, tpidrro_el0) == 808);
};

/// 原生函数逃逸调用帧（固定 480 字节，16 字节对齐）
///
/// 由混合引擎外层循环填充后交给 `runidbg_native_escape_call`，
/// 汇编桥将 `x[0..9]`、`q[0..8]` 与 `stack_args` 装填至真实 CPU 并 `BLR target_pc`，
/// 调用完毕后将真实返回值写回 `x[0..9]`、`q[0..8]` 与 `nzcv`。
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct NativeCallFrame {
    /// 宿主原生函数地址（offset 0）
    pub target_pc: u64,
    /// X0..X8（含 X8 间接结构体返回指针，offset 8..80）
    pub x: [u64; 9],
    /// Q0..Q7（浮点/NEON 参数与 HFA 返回值，offset 80..208）
    pub q: [[u64; 2]; 8],
    /// 返回后的 NZCV 条件标志（offset 208）
    pub nzcv: u64,
    /// 有效栈参数字节数（0..=256，offset 216）
    pub stack_arg_bytes: u64,
    /// 从模拟栈顶 `[uc_sp .. uc_sp + 256]` 拷贝的栈参数窗口（offset 224..480）
    pub stack_args: [u8; 256],
}

const _: () = {
    assert!(size_of::<NativeCallFrame>() == 480);
    assert!(offset_of!(NativeCallFrame, target_pc) == 0);
    assert!(offset_of!(NativeCallFrame, x) == 8);
    assert!(offset_of!(NativeCallFrame, q) == 80);
    assert!(offset_of!(NativeCallFrame, nzcv) == 208);
    assert!(offset_of!(NativeCallFrame, stack_arg_bytes) == 216);
    assert!(offset_of!(NativeCallFrame, stack_args) == 224);
};

impl Default for NativeCallFrame {
    fn default() -> Self {
        Self {
            target_pc: 0,
            x: [0; 9],
            q: [[0; 2]; 8],
            nzcv: 0,
            stack_arg_bytes: 0,
            stack_args: [0u8; 256],
        }
    }
}

/// 非局部原生返回锚点（固定 416 字节，16 字节对齐）
///
/// 当目标函数在模拟/QBDI 期间通过信号处理器 `siglongjmp`（如 `liboecsec_ov.so` / `libmetasec_ov.so`
/// 的 `sigaction(64)` + `tgkill(64)` + 内联 `siglongjmp`）脱离引擎切到真机原生执行并最终 `RET` 到
/// `runidbg_emulation_return_sentinel` 时，由汇编着陆桩捕获真实返回值并无损恢复宿主调用栈与 `X18`。
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct ReturnSentinelAnchor {
    /// 宿主被调用者保存通用寄存器 X19..X30（offset 0..96）
    pub host_x19_x30: [u64; 12],
    /// 宿主调用栈顶 SP（offset 96）
    pub host_sp: u64,
    /// 宿主 X18（Android ShadowCallStack 指针，offset 104）
    pub host_x18: u64,
    /// 宿主被调用者保存浮点寄存器 D8..D15（offset 112..176）
    pub host_d8_d15: [u64; 8],
    /// 非局部原生返回捕获的 X0..X8（offset 176..248）
    pub ret_x: [u64; 9],
    /// 非局部原生返回捕获的 NZCV（offset 248）
    pub ret_nzcv: u64,
    /// 非局部原生返回捕获的 Q0..Q7（offset 256..384）
    pub ret_q: [[u64; 2]; 8],
    /// 同线程嵌套调用链指针（offset 384）
    pub prev: *mut ReturnSentinelAnchor,
    /// 所属模拟虚拟栈底（用于嵌套重入场景按 `returning_sp` 精确匹配锚点，offset 392）
    pub emu_stack_lo: u64,
    /// 所属模拟虚拟栈顶（含边界 `returning_sp == emu_stack_hi`，offset 400）
    pub emu_stack_hi: u64,
    /// 16B 对齐填充（offset 408）
    pub _pad: u64,
}

const _: () = {
    assert!(size_of::<ReturnSentinelAnchor>() == 416);
    assert!(offset_of!(ReturnSentinelAnchor, host_x19_x30) == 0);
    assert!(offset_of!(ReturnSentinelAnchor, host_sp) == 96);
    assert!(offset_of!(ReturnSentinelAnchor, host_x18) == 104);
    assert!(offset_of!(ReturnSentinelAnchor, host_d8_d15) == 112);
    assert!(offset_of!(ReturnSentinelAnchor, ret_x) == 176);
    assert!(offset_of!(ReturnSentinelAnchor, ret_nzcv) == 248);
    assert!(offset_of!(ReturnSentinelAnchor, ret_q) == 256);
    assert!(offset_of!(ReturnSentinelAnchor, prev) == 384);
    assert!(offset_of!(ReturnSentinelAnchor, emu_stack_lo) == 392);
    assert!(offset_of!(ReturnSentinelAnchor, emu_stack_hi) == 400);
};

impl Default for ReturnSentinelAnchor {
    fn default() -> Self {
        Self {
            host_x19_x30: [0; 12],
            host_sp: 0,
            host_x18: 0,
            host_d8_d15: [0; 8],
            ret_x: [0; 9],
            ret_nzcv: 0,
            ret_q: [[0; 2]; 8],
            prev: ptr::null_mut(),
            emu_stack_lo: 0,
            emu_stack_hi: 0,
            _pad: 0,
        }
    }
}

impl ReturnSentinelAnchor {
    #[inline]
    pub fn with_emu_stack(emu_stack_lo: u64, emu_stack_hi: u64) -> Self {
        Self {
            emu_stack_lo,
            emu_stack_hi,
            ..Self::default()
        }
    }
}

/// 原始 `pthread_key_t`（无析构回调）：
/// 1. 零每线程 `Box` 堆分配；
/// 2. 永不进入 Rust `thread_local!` 的 `DESTROYED` 态（线程退出析构期调用 Hook 依然有效）；
/// 3. `pop` / `unlink` 路径仅做一次 Acquire 加载 + 无锁 `pthread_getspecific`/`pthread_setspecific`。
#[cfg(target_arch = "aarch64")]
static RETURN_ANCHOR_KEY: OnceLock<libc::pthread_key_t> = OnceLock::new();

#[cfg(target_arch = "aarch64")]
#[inline]
fn get_or_init_return_anchor_key() -> libc::pthread_key_t {
    *RETURN_ANCHOR_KEY.get_or_init(|| {
        let mut key: libc::pthread_key_t = 0;
        // SAFETY: 传入无析构回调的 pthread_key_create，仅存放当前线程栈上侵入式链头指针
        let rc = unsafe { libc::pthread_key_create(&mut key, None) };
        assert_eq!(rc, 0, "pthread_key_create for return anchor failed");
        key
    })
}

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
core::arch::global_asm!(
    ".private_extern _runidbg_push_return_anchor",
    ".private_extern _runidbg_unlink_return_anchor",
    ".private_extern _runidbg_pop_return_anchor",
);

#[cfg(all(target_arch = "aarch64", not(target_os = "macos")))]
core::arch::global_asm!(
    ".hidden runidbg_push_return_anchor",
    ".hidden runidbg_unlink_return_anchor",
    ".hidden runidbg_pop_return_anchor",
);

#[cfg(target_arch = "aarch64")]
#[no_mangle]
extern "C" fn runidbg_push_return_anchor(anchor: *mut ReturnSentinelAnchor) {
    if anchor.is_null() {
        return;
    }
    let key = get_or_init_return_anchor_key();
    // SAFETY: key 有效；anchor 由 runidbg_with_return_sentinel 在当前线程栈上独占传入
    unsafe {
        let prev = libc::pthread_getspecific(key) as *mut ReturnSentinelAnchor;
        (*anchor).prev = prev;
        let _ = libc::pthread_setspecific(key, anchor as *const c_void);
    }
}

/// 正常返回路径精确摘除指定 `anchor`（常规 O(1) 命中链头；异常错位时亦绝不误弹外层锚点）
#[cfg(target_arch = "aarch64")]
#[no_mangle]
extern "C" fn runidbg_unlink_return_anchor(anchor: *mut ReturnSentinelAnchor) {
    if anchor.is_null() {
        return;
    }
    let Some(&key) = RETURN_ANCHOR_KEY.get() else {
        return;
    };
    // SAFETY: 链表全部节点位于当前线程活跃调用栈帧上且单线程独占访问
    unsafe {
        let head = libc::pthread_getspecific(key) as *mut ReturnSentinelAnchor;
        if head == anchor {
            let next = (*anchor).prev;
            (*anchor).prev = ptr::null_mut();
            let _ = libc::pthread_setspecific(key, next as *const c_void);
            return;
        }
        let mut prev = head;
        while !prev.is_null() {
            let cur = (*prev).prev;
            if cur == anchor {
                (*prev).prev = (*anchor).prev;
                (*anchor).prev = ptr::null_mut();
                return;
            }
            prev = cur;
        }
    }
}

/// 非局部返回着陆路径按 `returning_sp` 匹配并弹出所属锚点（嵌套场景防误弹内层锚点）
#[cfg(target_arch = "aarch64")]
#[no_mangle]
extern "C" fn runidbg_pop_return_anchor(returning_sp: u64) -> *mut ReturnSentinelAnchor {
    let Some(&key) = RETURN_ANCHOR_KEY.get() else {
        return ptr::null_mut();
    };
    // SAFETY: 链表全部节点由成对的 runidbg_push_return_anchor 压入且位于当前线程宿主栈上
    unsafe {
        let head = libc::pthread_getspecific(key) as *mut ReturnSentinelAnchor;
        if head.is_null() {
            return ptr::null_mut();
        }
        let mut target = head;
        if returning_sp != 0 {
            let mut cur = head;
            while !cur.is_null() {
                let lo = (*cur).emu_stack_lo;
                let hi = (*cur).emu_stack_hi;
                if lo != 0 && returning_sp >= lo && returning_sp <= hi {
                    target = cur;
                    break;
                }
                cur = (*cur).prev;
            }
        }
        // 将链头推进至 target.prev，并清空 target 及被跨越的内层锚点 prev 指针
        let next_head = (*target).prev;
        let mut cur = head;
        while !cur.is_null() {
            let p = (*cur).prev;
            (*cur).prev = ptr::null_mut();
            if cur == target {
                break;
            }
            cur = p;
        }
        let _ = libc::pthread_setspecific(key, next_head as *const c_void);
        target
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
core::arch::global_asm!(
    r#"
    .section __TEXT,__text,regular,pure_instructions
    .p2align 4
    .globl _runidbg_native_escape_call
    .private_extern _runidbg_native_escape_call
_runidbg_native_escape_call:
    .cfi_startproc
    .inst 0xd503245f                  // bti c (NOP on non-BTI)
    stp x29, x30, [sp, #-32]!
    .cfi_def_cfa_offset 32
    .cfi_offset x29, -32
    .cfi_offset x30, -24
    stp x19, x20, [sp, #16]
    .cfi_offset x19, -16
    .cfi_offset x20, -8
    mov x29, sp
    .cfi_def_cfa_register x29

    mov x19, x0                       // x19 = NativeCallFrame*
    sub sp, sp, #256                  // 预留 256B 原生栈参数区（保持 16B 对齐）

    // 将 frame->stack_args (offset 224, 256B) 拷贝到 [sp, #0..256]
    add x9, x19, #224
    mov x10, sp
    mov x11, #8                       // 8 * 32 = 256 字节
1:
    ldp x12, x13, [x9], #16
    ldp x14, x15, [x9], #16
    stp x12, x13, [x10], #16
    stp x14, x15, [x10], #16
    subs x11, x11, #1
    b.ne 1b

    // 装填 Q0..Q7 (offset 80..208)
    ldp q0, q1, [x19, #80]
    ldp q2, q3, [x19, #112]
    ldp q4, q5, [x19, #144]
    ldp q6, q7, [x19, #176]

    // 装填 X0..X8 与目标函数指针 X16（不动 X18）
    ldr x16, [x19, #0]
    ldr x8,  [x19, #72]
    ldp x0, x1, [x19, #8]
    ldp x2, x3, [x19, #24]
    ldp x4, x5, [x19, #40]
    ldp x6, x7, [x19, #56]

    blr x16

    // 回写返回值 X0..X8、Q0..Q7、NZCV
    stp x0, x1, [x19, #8]
    stp x2, x3, [x19, #24]
    stp x4, x5, [x19, #40]
    stp x6, x7, [x19, #56]
    str x8, [x19, #72]
    stp q0, q1, [x19, #80]
    stp q2, q3, [x19, #112]
    stp q4, q5, [x19, #144]
    stp q6, q7, [x19, #176]
    mrs x9, nzcv
    str x9, [x19, #208]

    add sp, sp, #256
    .cfi_def_cfa sp, 32
    ldp x19, x20, [sp, #16]
    .cfi_restore x19
    .cfi_restore x20
    ldp x29, x30, [sp], #32
    .cfi_restore x29
    .cfi_restore x30
    .cfi_def_cfa sp, 0
    ret
    .cfi_endproc

    .p2align 4
    .globl _runidbg_hook_common_trampoline
    .private_extern _runidbg_hook_common_trampoline
_runidbg_hook_common_trampoline:
    .cfi_startproc
    .inst 0xd50324df                  // bti jc (NOP on non-BTI)
    // 入口约定：X16 = hook_id，其余全部寄存器（X0..X15, X18..X30, SP, Q0..Q31, NZCV）均原样保持
    sub sp, sp, #816
    .cfi_def_cfa_offset 816

    // 保存 X0..X30
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30,      [sp, #240]
    .cfi_offset x19, -664
    .cfi_offset x20, -656
    .cfi_offset x21, -648
    .cfi_offset x22, -640
    .cfi_offset x23, -632
    .cfi_offset x24, -624
    .cfi_offset x25, -616
    .cfi_offset x26, -608
    .cfi_offset x27, -600
    .cfi_offset x28, -592
    .cfi_offset x29, -584
    .cfi_offset x30, -576

    // 保存原始 SP、NZCV（并清零 _pad0）、hook_id、TLS
    add x9, sp, #816
    str x9,  [sp, #248]
    mrs x9, nzcv
    stp x9, xzr, [sp, #256]
    str x16, [sp, #784]
    str xzr, [sp, #792]
    mrs x9, tpidr_el0
    str x9,  [sp, #800]
    mrs x9, tpidrro_el0
    str x9,  [sp, #808]

    // 保存 Q0..Q31 (offset 272..784)
    stp q0,  q1,  [sp, #272]
    stp q2,  q3,  [sp, #304]
    stp q4,  q5,  [sp, #336]
    stp q6,  q7,  [sp, #368]
    stp q8,  q9,  [sp, #400]
    stp q10, q11, [sp, #432]
    stp q12, q13, [sp, #464]
    stp q14, q15, [sp, #496]
    stp q16, q17, [sp, #528]
    stp q18, q19, [sp, #560]
    stp q20, q21, [sp, #592]
    stp q22, q23, [sp, #624]
    stp q24, q25, [sp, #656]
    stp q26, q27, [sp, #688]
    stp q28, q29, [sp, #720]
    stp q30, q31, [sp, #752]
    .cfi_offset d8,  -416
    .cfi_offset d9,  -400
    .cfi_offset d10, -384
    .cfi_offset d11, -368
    .cfi_offset d12, -352
    .cfi_offset d13, -336
    .cfi_offset d14, -320
    .cfi_offset d15, -304

    // 调用 Rust 分发器：u64 runidbg_hook_dispatch(SavedNativeContext *ctx)
    mov x0, sp
    bl _runidbg_hook_dispatch
    cbnz x0, 2f

    // 路径 A：模拟已完成，恢复返回值与 callee-saved 寄存器（绝不覆写平台保留寄存器 X18）并直接返回原调用方
    .cfi_remember_state
    ldp q0,  q1,  [sp, #272]
    ldp q2,  q3,  [sp, #304]
    ldp q4,  q5,  [sp, #336]
    ldp q6,  q7,  [sp, #368]
    ldp q8,  q9,  [sp, #400]
    ldp q10, q11, [sp, #432]
    ldp q12, q13, [sp, #464]
    ldp q14, q15, [sp, #496]
    ldp q16, q17, [sp, #528]
    ldp q18, q19, [sp, #560]
    ldp q20, q21, [sp, #592]
    ldp q22, q23, [sp, #624]
    ldp q24, q25, [sp, #656]
    ldp q26, q27, [sp, #688]
    ldp q28, q29, [sp, #720]
    ldp q30, q31, [sp, #752]
    .cfi_restore d8
    .cfi_restore d9
    .cfi_restore d10
    .cfi_restore d11
    .cfi_restore d12
    .cfi_restore d13
    .cfi_restore d14
    .cfi_restore d15

    ldr x9, [sp, #256]
    msr nzcv, x9

    ldp x0,  x1,  [sp, #0]
    ldp x2,  x3,  [sp, #16]
    ldp x4,  x5,  [sp, #32]
    ldp x6,  x7,  [sp, #48]
    ldp x8,  x9,  [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldr x19,      [sp, #152]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30,      [sp, #240]
    .cfi_restore x19
    .cfi_restore x20
    .cfi_restore x21
    .cfi_restore x22
    .cfi_restore x23
    .cfi_restore x24
    .cfi_restore x25
    .cfi_restore x26
    .cfi_restore x27
    .cfi_restore x28
    .cfi_restore x29
    .cfi_restore x30

    add sp, sp, #816
    .cfi_def_cfa_offset 0
    ret

2:
    // 路径 B：零栈帧尾跳转至重定位后的原始函数回退跳板（X0 = fallback_addr；绝不覆写平台保留寄存器 X18）
    .cfi_restore_state
    mov x16, x0
    ldp q0,  q1,  [sp, #272]
    ldp q2,  q3,  [sp, #304]
    ldp q4,  q5,  [sp, #336]
    ldp q6,  q7,  [sp, #368]
    ldp q8,  q9,  [sp, #400]
    ldp q10, q11, [sp, #432]
    ldp q12, q13, [sp, #464]
    ldp q14, q15, [sp, #496]
    ldp q16, q17, [sp, #528]
    ldp q18, q19, [sp, #560]
    ldp q20, q21, [sp, #592]
    ldp q22, q23, [sp, #624]
    ldp q24, q25, [sp, #656]
    ldp q26, q27, [sp, #688]
    ldp q28, q29, [sp, #720]
    ldp q30, q31, [sp, #752]
    .cfi_restore d8
    .cfi_restore d9
    .cfi_restore d10
    .cfi_restore d11
    .cfi_restore d12
    .cfi_restore d13
    .cfi_restore d14
    .cfi_restore d15

    ldr x17, [sp, #256]
    msr nzcv, x17

    ldp x0,  x1,  [sp, #0]
    ldp x2,  x3,  [sp, #16]
    ldp x4,  x5,  [sp, #32]
    ldp x6,  x7,  [sp, #48]
    ldp x8,  x9,  [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldr x19,      [sp, #152]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30,      [sp, #240]
    .cfi_restore x19
    .cfi_restore x20
    .cfi_restore x21
    .cfi_restore x22
    .cfi_restore x23
    .cfi_restore x24
    .cfi_restore x25
    .cfi_restore x26
    .cfi_restore x27
    .cfi_restore x28
    .cfi_restore x29
    .cfi_restore x30

    add sp, sp, #816
    .cfi_def_cfa_offset 0
    br x16
    .cfi_endproc

    .p2align 4
    .globl _runidbg_with_return_sentinel
    .private_extern _runidbg_with_return_sentinel
_runidbg_with_return_sentinel:
    .cfi_startproc
    .inst 0xd503245f                  // bti c
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x9, sp
    str x9, [x0, #96]
    stp d8,  d9,  [x0, #112]
    stp d10, d11, [x0, #128]
    stp d12, d13, [x0, #144]
    stp d14, d15, [x0, #160]

    stp x29, x30, [sp, #-48]!
    .cfi_def_cfa_offset 48
    .cfi_offset x29, -48
    .cfi_offset x30, -40
    stp x19, x20, [sp, #16]
    .cfi_offset x19, -32
    .cfi_offset x20, -24
    str x21, [sp, #32]
    .cfi_offset x21, -16
    mov x29, sp
    .cfi_def_cfa_register x29

    mov x21, x0
    mov x19, x1
    mov x20, x2
    bl _runidbg_push_return_anchor
    mov x0, x20
    blr x19
    mov x0, x21
    bl _runidbg_unlink_return_anchor

    .cfi_def_cfa sp, 48
    ldr x21, [sp, #32]
    .cfi_restore x21
    ldp x19, x20, [sp, #16]
    .cfi_restore x19
    .cfi_restore x20
    ldp x29, x30, [sp], #48
    .cfi_restore x29
    .cfi_restore x30
    .cfi_def_cfa sp, 0
    mov w0, #0
    ret
    .cfi_endproc

    .p2align 4
    .globl _runidbg_emulation_return_sentinel
    .private_extern _runidbg_emulation_return_sentinel
_runidbg_emulation_return_sentinel:
    .cfi_startproc
    .inst 0xd50324df                  // bti jc
    mov x10, sp                       // 保存精确返回 SP（供按模拟栈范围匹配锚点）
    and x9, x10, #-16                 // 防御性 16B 对齐，杜绝非对齐 RET 触发 SIGBUS
    mov sp, x9
    sub sp, sp, #208
    .cfi_def_cfa_offset 208
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    mrs x9, nzcv
    stp x8, x9, [sp, #64]
    stp q0, q1, [sp, #80]
    stp q2, q3, [sp, #112]
    stp q4, q5, [sp, #144]
    stp q6, q7, [sp, #176]

    mov x0, x10
    bl _runidbg_pop_return_anchor
    cbz x0, 9f

    ldp x9, x10, [sp, #0]
    stp x9, x10, [x0, #176]
    ldp x9, x10, [sp, #16]
    stp x9, x10, [x0, #192]
    ldp x9, x10, [sp, #32]
    stp x9, x10, [x0, #208]
    ldp x9, x10, [sp, #48]
    stp x9, x10, [x0, #224]
    ldp x9, x10, [sp, #64]
    stp x9, x10, [x0, #240]
    ldp q0, q1, [sp, #80]
    stp q0, q1, [x0, #256]
    ldp q2, q3, [sp, #112]
    stp q2, q3, [x0, #288]
    ldp q4, q5, [sp, #144]
    stp q4, q5, [x0, #320]
    ldp q6, q7, [sp, #176]
    stp q6, q7, [x0, #352]

    ldp d8,  d9,  [x0, #112]
    ldp d10, d11, [x0, #128]
    ldp d12, d13, [x0, #144]
    ldp d14, d15, [x0, #160]
    ldr x9, [x0, #96]
    mov sp, x9
    ldp x19, x20, [x0, #0]
    ldp x21, x22, [x0, #16]
    ldp x23, x24, [x0, #32]
    ldp x25, x26, [x0, #48]
    ldp x27, x28, [x0, #64]
    ldp x29, x30, [x0, #80]
    mov w0, #1
    ret
9:
    brk #0xdead
    .cfi_endproc
    "#
);

#[cfg(all(target_arch = "aarch64", not(target_os = "macos")))]
core::arch::global_asm!(
    r#"
    .section .text
    .p2align 4
    .globl runidbg_native_escape_call
    .hidden runidbg_native_escape_call
    .type runidbg_native_escape_call, %function
runidbg_native_escape_call:
    .cfi_startproc
    .inst 0xd503245f                  // bti c
    stp x29, x30, [sp, #-32]!
    .cfi_def_cfa_offset 32
    .cfi_offset x29, -32
    .cfi_offset x30, -24
    stp x19, x20, [sp, #16]
    .cfi_offset x19, -16
    .cfi_offset x20, -8
    mov x29, sp
    .cfi_def_cfa_register x29

    mov x19, x0                       // x19 = NativeCallFrame*
    sub sp, sp, #256

    add x9, x19, #224
    mov x10, sp
    mov x11, #8
1:
    ldp x12, x13, [x9], #16
    ldp x14, x15, [x9], #16
    stp x12, x13, [x10], #16
    stp x14, x15, [x10], #16
    subs x11, x11, #1
    b.ne 1b

    ldp q0, q1, [x19, #80]
    ldp q2, q3, [x19, #112]
    ldp q4, q5, [x19, #144]
    ldp q6, q7, [x19, #176]

    ldr x16, [x19, #0]
    ldr x8,  [x19, #72]
    ldp x0, x1, [x19, #8]
    ldp x2, x3, [x19, #24]
    ldp x4, x5, [x19, #40]
    ldp x6, x7, [x19, #56]

    blr x16

    stp x0, x1, [x19, #8]
    stp x2, x3, [x19, #24]
    stp x4, x5, [x19, #40]
    stp x6, x7, [x19, #56]
    str x8, [x19, #72]
    stp q0, q1, [x19, #80]
    stp q2, q3, [x19, #112]
    stp q4, q5, [x19, #144]
    stp q6, q7, [x19, #176]
    mrs x9, nzcv
    str x9, [x19, #208]

    add sp, sp, #256
    .cfi_def_cfa sp, 32
    ldp x19, x20, [sp, #16]
    .cfi_restore x19
    .cfi_restore x20
    ldp x29, x30, [sp], #32
    .cfi_restore x29
    .cfi_restore x30
    .cfi_def_cfa sp, 0
    ret
    .cfi_endproc
    .size runidbg_native_escape_call, .-runidbg_native_escape_call

    .p2align 4
    .globl runidbg_hook_common_trampoline
    .hidden runidbg_hook_common_trampoline
    .type runidbg_hook_common_trampoline, %function
runidbg_hook_common_trampoline:
    .cfi_startproc
    .inst 0xd50324df                  // bti jc
    sub sp, sp, #816
    .cfi_def_cfa_offset 816

    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30,      [sp, #240]
    .cfi_offset x19, -664
    .cfi_offset x20, -656
    .cfi_offset x21, -648
    .cfi_offset x22, -640
    .cfi_offset x23, -632
    .cfi_offset x24, -624
    .cfi_offset x25, -616
    .cfi_offset x26, -608
    .cfi_offset x27, -600
    .cfi_offset x28, -592
    .cfi_offset x29, -584
    .cfi_offset x30, -576

    add x9, sp, #816
    str x9,  [sp, #248]
    mrs x9, nzcv
    stp x9, xzr, [sp, #256]
    str x16, [sp, #784]
    str xzr, [sp, #792]
    mrs x9, tpidr_el0
    str x9,  [sp, #800]
    str xzr, [sp, #808]

    stp q0,  q1,  [sp, #272]
    stp q2,  q3,  [sp, #304]
    stp q4,  q5,  [sp, #336]
    stp q6,  q7,  [sp, #368]
    stp q8,  q9,  [sp, #400]
    stp q10, q11, [sp, #432]
    stp q12, q13, [sp, #464]
    stp q14, q15, [sp, #496]
    stp q16, q17, [sp, #528]
    stp q18, q19, [sp, #560]
    stp q20, q21, [sp, #592]
    stp q22, q23, [sp, #624]
    stp q24, q25, [sp, #656]
    stp q26, q27, [sp, #688]
    stp q28, q29, [sp, #720]
    stp q30, q31, [sp, #752]
    .cfi_offset d8,  -416
    .cfi_offset d9,  -400
    .cfi_offset d10, -384
    .cfi_offset d11, -368
    .cfi_offset d12, -352
    .cfi_offset d13, -336
    .cfi_offset d14, -320
    .cfi_offset d15, -304

    mov x0, sp
    bl runidbg_hook_dispatch
    cbnz x0, 2f

    .cfi_remember_state
    ldp q0,  q1,  [sp, #272]
    ldp q2,  q3,  [sp, #304]
    ldp q4,  q5,  [sp, #336]
    ldp q6,  q7,  [sp, #368]
    ldp q8,  q9,  [sp, #400]
    ldp q10, q11, [sp, #432]
    ldp q12, q13, [sp, #464]
    ldp q14, q15, [sp, #496]
    ldp q16, q17, [sp, #528]
    ldp q18, q19, [sp, #560]
    ldp q20, q21, [sp, #592]
    ldp q22, q23, [sp, #624]
    ldp q24, q25, [sp, #656]
    ldp q26, q27, [sp, #688]
    ldp q28, q29, [sp, #720]
    ldp q30, q31, [sp, #752]
    .cfi_restore d8
    .cfi_restore d9
    .cfi_restore d10
    .cfi_restore d11
    .cfi_restore d12
    .cfi_restore d13
    .cfi_restore d14
    .cfi_restore d15

    ldr x9, [sp, #256]
    msr nzcv, x9

    ldp x0,  x1,  [sp, #0]
    ldp x2,  x3,  [sp, #16]
    ldp x4,  x5,  [sp, #32]
    ldp x6,  x7,  [sp, #48]
    ldp x8,  x9,  [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldr x19,      [sp, #152]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30,      [sp, #240]
    .cfi_restore x19
    .cfi_restore x20
    .cfi_restore x21
    .cfi_restore x22
    .cfi_restore x23
    .cfi_restore x24
    .cfi_restore x25
    .cfi_restore x26
    .cfi_restore x27
    .cfi_restore x28
    .cfi_restore x29
    .cfi_restore x30

    add sp, sp, #816
    .cfi_def_cfa_offset 0
    ret

2:
    .cfi_restore_state
    mov x16, x0
    ldp q0,  q1,  [sp, #272]
    ldp q2,  q3,  [sp, #304]
    ldp q4,  q5,  [sp, #336]
    ldp q6,  q7,  [sp, #368]
    ldp q8,  q9,  [sp, #400]
    ldp q10, q11, [sp, #432]
    ldp q12, q13, [sp, #464]
    ldp q14, q15, [sp, #496]
    ldp q16, q17, [sp, #528]
    ldp q18, q19, [sp, #560]
    ldp q20, q21, [sp, #592]
    ldp q22, q23, [sp, #624]
    ldp q24, q25, [sp, #656]
    ldp q26, q27, [sp, #688]
    ldp q28, q29, [sp, #720]
    ldp q30, q31, [sp, #752]
    .cfi_restore d8
    .cfi_restore d9
    .cfi_restore d10
    .cfi_restore d11
    .cfi_restore d12
    .cfi_restore d13
    .cfi_restore d14
    .cfi_restore d15

    ldr x17, [sp, #256]
    msr nzcv, x17

    ldp x0,  x1,  [sp, #0]
    ldp x2,  x3,  [sp, #16]
    ldp x4,  x5,  [sp, #32]
    ldp x6,  x7,  [sp, #48]
    ldp x8,  x9,  [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldr x19,      [sp, #152]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30,      [sp, #240]
    .cfi_restore x19
    .cfi_restore x20
    .cfi_restore x21
    .cfi_restore x22
    .cfi_restore x23
    .cfi_restore x24
    .cfi_restore x25
    .cfi_restore x26
    .cfi_restore x27
    .cfi_restore x28
    .cfi_restore x29
    .cfi_restore x30

    add sp, sp, #816
    .cfi_def_cfa_offset 0
    br x16
    .cfi_endproc
    .size runidbg_hook_common_trampoline, .-runidbg_hook_common_trampoline

    .p2align 4
    .globl runidbg_with_return_sentinel
    .hidden runidbg_with_return_sentinel
    .type runidbg_with_return_sentinel, %function
runidbg_with_return_sentinel:
    .cfi_startproc
    .inst 0xd503245f                  // bti c
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x9, sp
    str x9,  [x0, #96]
    str x18, [x0, #104]
    stp d8,  d9,  [x0, #112]
    stp d10, d11, [x0, #128]
    stp d12, d13, [x0, #144]
    stp d14, d15, [x0, #160]

    stp x29, x30, [sp, #-48]!
    .cfi_def_cfa_offset 48
    .cfi_offset x29, -48
    .cfi_offset x30, -40
    stp x19, x20, [sp, #16]
    .cfi_offset x19, -32
    .cfi_offset x20, -24
    str x21, [sp, #32]
    .cfi_offset x21, -16
    mov x29, sp
    .cfi_def_cfa_register x29

    mov x21, x0
    mov x19, x1
    mov x20, x2
    bl runidbg_push_return_anchor
    mov x0, x20
    blr x19
    mov x0, x21
    bl runidbg_unlink_return_anchor

    .cfi_def_cfa sp, 48
    ldr x21, [sp, #32]
    .cfi_restore x21
    ldp x19, x20, [sp, #16]
    .cfi_restore x19
    .cfi_restore x20
    ldp x29, x30, [sp], #48
    .cfi_restore x29
    .cfi_restore x30
    .cfi_def_cfa sp, 0
    mov w0, #0
    ret
    .cfi_endproc
    .size runidbg_with_return_sentinel, .-runidbg_with_return_sentinel

    .p2align 4
    .globl runidbg_emulation_return_sentinel
    .hidden runidbg_emulation_return_sentinel
    .type runidbg_emulation_return_sentinel, %function
runidbg_emulation_return_sentinel:
    .cfi_startproc
    .inst 0xd50324df                  // bti jc
    mov x10, sp                       // 保存精确返回 SP（供按模拟栈范围匹配锚点）
    and x9, x10, #-16                 // 防御性 16B 对齐，杜绝非对齐 RET 触发 SIGBUS
    mov sp, x9
    sub sp, sp, #464                  // [sp,#0..208]=返回值暂存; [sp,#208..464]=256B 安全临时 X18 SCS
    .cfi_def_cfa_offset 464
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    mrs x9, nzcv
    stp x8, x9, [sp, #64]
    stp q0, q1, [sp, #80]
    stp q2, q3, [sp, #112]
    stp q4, q5, [sp, #144]
    stp q6, q7, [sp, #176]

    mov x0, x10
    add x18, sp, #208                 // 切至栈上可写 256B 临时 SCS，保护 Bionic libc pthread_get/setspecific
    bl runidbg_pop_return_anchor
    cbz x0, 9f

    ldp x9, x10, [sp, #0]
    stp x9, x10, [x0, #176]
    ldp x9, x10, [sp, #16]
    stp x9, x10, [x0, #192]
    ldp x9, x10, [sp, #32]
    stp x9, x10, [x0, #208]
    ldp x9, x10, [sp, #48]
    stp x9, x10, [x0, #224]
    ldp x9, x10, [sp, #64]
    stp x9, x10, [x0, #240]
    ldp q0, q1, [sp, #80]
    stp q0, q1, [x0, #256]
    ldp q2, q3, [sp, #112]
    stp q2, q3, [x0, #288]
    ldp q4, q5, [sp, #144]
    stp q4, q5, [x0, #320]
    ldp q6, q7, [sp, #176]
    stp q6, q7, [x0, #352]

    ldp d8,  d9,  [x0, #112]
    ldp d10, d11, [x0, #128]
    ldp d12, d13, [x0, #144]
    ldp d14, d15, [x0, #160]
    ldr x18, [x0, #104]
    ldr x9,  [x0, #96]
    mov sp, x9
    ldp x19, x20, [x0, #0]
    ldp x21, x22, [x0, #16]
    ldp x23, x24, [x0, #32]
    ldp x25, x26, [x0, #48]
    ldp x27, x28, [x0, #64]
    ldp x29, x30, [x0, #80]
    mov w0, #1
    ret
9:
    brk #0xdead
    .cfi_endproc
    .size runidbg_emulation_return_sentinel, .-runidbg_emulation_return_sentinel
    "#
);

#[cfg(target_arch = "aarch64")]
extern "C" {
    /// 通过 ARM64 汇编桥在真实宿主 CPU 上执行外部函数
    pub fn runidbg_native_escape_call(frame: *mut NativeCallFrame);
    /// 通用 Inline Hook 汇编入口（仅取地址供 per-hook stub 跳转）
    pub fn runidbg_hook_common_trampoline();
    /// 在受保护的返回哨兵锚点内执行 `body(arg)`：正常返回 `0`；若期间触发 `siglongjmp` 等非局部脱离并在真机 `RET` 至哨兵，则返回 `1`
    pub fn runidbg_with_return_sentinel(
        anchor: *mut ReturnSentinelAnchor,
        body: extern "C" fn(*mut c_void),
        arg: *mut c_void,
    ) -> u8;
    /// 可执行模拟返回哨兵着陆桩（正常模拟在到达前停机；仅在非局部原生脱离后被真机 `RET` 命中）
    pub fn runidbg_emulation_return_sentinel();
}

/// 获取通用 Hook 汇编入口虚拟地址
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn common_trampoline_addr() -> u64 {
    runidbg_hook_common_trampoline as *const () as usize as u64
}

/// 获取可执行模拟返回哨兵地址（替代原不可映射的 `0xdead0000`，彻底免疫信号处理器 `siglongjmp` 脱离崩溃）
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn emulation_return_sentinel_addr() -> u64 {
    runidbg_emulation_return_sentinel as *const () as usize as u64
}

/// 非 AArch64 主机构建占位（仅保证文档与配置解析在 x86_64 上可通过 `cargo check`）
#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn runidbg_native_escape_call(_frame: *mut NativeCallFrame) {
    panic!("runidbg_native_escape_call 仅支持 AArch64 架构");
}

#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn runidbg_with_return_sentinel(
    _anchor: *mut ReturnSentinelAnchor,
    body: extern "C" fn(*mut c_void),
    arg: *mut c_void,
) -> u8 {
    body(arg);
    0
}

#[cfg(not(target_arch = "aarch64"))]
pub fn common_trampoline_addr() -> u64 {
    0
}

#[cfg(not(target_arch = "aarch64"))]
pub fn emulation_return_sentinel_addr() -> u64 {
    0x0000_0000_DEAD_0000
}
