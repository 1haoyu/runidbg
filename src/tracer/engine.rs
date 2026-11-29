use std::fs::OpenOptions;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use memmap2::MmapMut;
use unicorn_engine::unicorn_const::{HookType, MemType};
use unicorn_engine::{RegisterARM64, UcHookId, Unicorn};

use crate::error::EmuResult;
use crate::tracer::analysis::{write_modules_sidecar, TraceModuleInfo};
use crate::tracer::archive::{TraceArchive, TraceArchiveInfo, TraceArchivePackOptions};
use crate::tracer::record::{
    decode_trace_record, format_ext_record, ExtKind, ExtRecord, HleOpEvent, TraceFilter,
    TraceLevel, TraceRecord, TraceStats, EXT_MEM_FLAG_FROM_HLE,
};

/// 单次 HLE `memcpy`/`memmove`/`memset` 拆分为 `ExtKind::MemWrite` 载荷记录的最大字节数（4 KiB = 最多 512 条 ExtRecord），
/// 完整覆盖字符串/密钥/结构体/协议载荷，同时防止超大 `memset`/`memcpy` 冲爆 `.ext` 缓冲。
pub const MAX_HLE_MEM_WRITE_PAYLOAD_BYTES: usize = 4096;

/// 追踪的 32 个核心 64 位寄存器列表：X0..X30 + SP
const TRACKED_REGS: [RegisterARM64; 32] = [
    RegisterARM64::X0,
    RegisterARM64::X1,
    RegisterARM64::X2,
    RegisterARM64::X3,
    RegisterARM64::X4,
    RegisterARM64::X5,
    RegisterARM64::X6,
    RegisterARM64::X7,
    RegisterARM64::X8,
    RegisterARM64::X9,
    RegisterARM64::X10,
    RegisterARM64::X11,
    RegisterARM64::X12,
    RegisterARM64::X13,
    RegisterARM64::X14,
    RegisterARM64::X15,
    RegisterARM64::X16,
    RegisterARM64::X17,
    RegisterARM64::X18,
    RegisterARM64::X19,
    RegisterARM64::X20,
    RegisterARM64::X21,
    RegisterARM64::X22,
    RegisterARM64::X23,
    RegisterARM64::X24,
    RegisterARM64::X25,
    RegisterARM64::X26,
    RegisterARM64::X27,
    RegisterARM64::X28,
    RegisterARM64::X29,
    RegisterARM64::X30,
    RegisterARM64::SP,
];

/// 主索引流存储后端
enum TraceSink {
    Memory(Vec<TraceRecord>),
    Mmap {
        path: PathBuf,
        mmap: MmapMut,
        max_records: usize,
        written: usize,
    },
}

/// 扩展事件流存储后端
enum ExtSink {
    Disabled,
    Memory(Vec<ExtRecord>),
    Mmap {
        path: PathBuf,
        mmap: MmapMut,
        max_records: usize,
        written: usize,
    },
}

/// 轻量、无锁、线程安全且支持回调内重入的 Trace 录制启停开关句柄
///
/// 内部以单个 `AtomicU64` 打包：
/// - `bit 0`: 当前是否处于录制开启态（`1 = active`, `0 = paused`）
/// - `bits 1..64`: 恢复代际号（每次 `false -> true` 恢复录制时递增，自动重置寄存器增量基线，避免暂停期间产生陈旧假 delta）
#[derive(Clone, Debug)]
pub struct TraceSwitch {
    state: Arc<AtomicU64>,
}

impl TraceSwitch {
    pub fn new(active: bool) -> Self {
        let init = if active { (1u64 << 1) | 1 } else { 0 };
        Self {
            state: Arc::new(AtomicU64::new(init)),
        }
    }

    #[inline(always)]
    pub fn is_active(&self) -> bool {
        (self.state.load(Ordering::Acquire) & 1) != 0
    }

    #[inline(always)]
    pub(crate) fn epoch(&self) -> u64 {
        self.state.load(Ordering::Acquire) >> 1
    }

    /// 设置录制开关并返回切换前的状态；仅在 `false -> true` 恢复时递增代际号以重置寄存器增量基线
    #[inline]
    pub fn set_active(&self, active: bool) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let prev_active = (cur & 1) != 0;
            if prev_active == active {
                return prev_active;
            }
            let next = if active {
                let next_epoch = (cur >> 1).wrapping_add(1);
                (next_epoch << 1) | 1
            } else {
                cur & !1
            };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return prev_active,
                Err(actual) => cur = actual,
            }
        }
    }

    /// 暂停录制（保留已录制内容与 Hook，不刷盘、不截断）
    #[inline]
    pub fn pause(&self) {
        self.set_active(false);
    }

    /// 恢复录制（自动递增代际号，首条恢复指令重新建立寄存器快照基线）
    #[inline]
    pub fn resume(&self) {
        self.set_active(true);
    }
}

/// 高性能分层双流二进制 Trace 引擎
pub struct BinaryTracer {
    sink: TraceSink,
    ext_sink: ExtSink,
    level: TraceLevel,
    filter: TraceFilter,
    /// 无锁录制启停开关（支持在原生/JNI Hook 回调或跨线程中安全暂停/恢复）
    switch: TraceSwitch,
    /// 上一次 `record_step` 观察到的恢复代际号（用于检测跨暂停恢复并重置寄存器基线）
    last_active_epoch: u64,
    /// 上一条指令执行前的寄存器快照，用于 O(1) 计算增量变化
    prev_regs: [u64; 32],
    /// 是否已完成首次快照初始化
    initialized: bool,
    /// 是否在首条指令 (`seq == 0`) 主动记录入口参数寄存器 (`X0..X7` + `SP`)，供进程内 Hook 场景直接支持反编译位精确自校验
    record_entry_regs: bool,
    /// 最近一条已记录指令的 `seq_low32` 与 `pc`（供内存 R/W Hook 关联）
    last_seq_low32: u32,
    last_pc: u64,
    /// 防止 `finalize()` 与 `Drop` 重复输出截断告警
    truncation_warned: bool,
    /// 已加载模块基址表（落盘 `.idx` 时写出同级 `.modules`，直出 `.rtrace` 时自动嵌入 `meta`）
    modules: Vec<TraceModuleInfo>,
    pub stats: TraceStats,
}

impl BinaryTracer {
    /// 创建纯内存预分配模式的 Tracer（默认 `RegDelta` 级别）
    pub fn new_in_memory(capacity: usize) -> Self {
        Self::new_in_memory_with_level(capacity, TraceLevel::RegDelta)
    }

    /// 创建指定分层级别的纯内存预分配 Tracer（`Full`/`RegDelta` 自动预分配扩展流缓冲）
    pub fn new_in_memory_with_level(capacity: usize, level: TraceLevel) -> Self {
        let ext_sink = match level {
            TraceLevel::Fast => ExtSink::Disabled,
            TraceLevel::RegDelta | TraceLevel::Full => {
                ExtSink::Memory(Vec::with_capacity(capacity.saturating_mul(2)))
            }
        };
        Self {
            sink: TraceSink::Memory(Vec::with_capacity(capacity)),
            ext_sink,
            level,
            filter: TraceFilter::new(),
            switch: TraceSwitch::new(false),
            last_active_epoch: 0,
            prev_regs: [0u64; 32],
            initialized: false,
            record_entry_regs: false,
            last_seq_low32: 0,
            last_pc: 0,
            truncation_warned: false,
            modules: Vec::new(),
            stats: TraceStats::default(),
        }
    }

    /// 创建基于 `memmap2` 的单流零拷贝落盘 Tracer（`trace.idx`）
    pub fn new_mmap(path: impl AsRef<Path>, max_records: usize) -> EmuResult<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let total_bytes = checked_mmap_bytes(max_records, size_of::<TraceRecord>())?;
        let mmap = create_mmap_file(&path_buf, total_bytes)?;
        Ok(Self {
            sink: TraceSink::Mmap {
                path: path_buf,
                mmap,
                max_records,
                written: 0,
            },
            ext_sink: ExtSink::Disabled,
            level: TraceLevel::RegDelta,
            filter: TraceFilter::new(),
            switch: TraceSwitch::new(false),
            last_active_epoch: 0,
            prev_regs: [0u64; 32],
            initialized: false,
            record_entry_regs: false,
            last_seq_low32: 0,
            last_pc: 0,
            truncation_warned: false,
            modules: Vec::new(),
            stats: TraceStats::default(),
        })
    }

    /// 创建双流零拷贝落盘 Tracer（`trace.idx` + `trace.ext`）
    pub fn new_dual_mmap(
        idx_path: impl AsRef<Path>,
        ext_path: impl AsRef<Path>,
        max_idx_records: usize,
        max_ext_records: usize,
        level: TraceLevel,
    ) -> EmuResult<Self> {
        let idx_buf = idx_path.as_ref().to_path_buf();
        let ext_buf = ext_path.as_ref().to_path_buf();
        let idx_bytes = checked_mmap_bytes(max_idx_records, size_of::<TraceRecord>())?;
        let ext_bytes = checked_mmap_bytes(max_ext_records, size_of::<ExtRecord>())?;
        let idx_mmap = create_mmap_file(&idx_buf, idx_bytes)?;
        let ext_mmap = create_mmap_file(&ext_buf, ext_bytes)?;

        Ok(Self {
            sink: TraceSink::Mmap {
                path: idx_buf,
                mmap: idx_mmap,
                max_records: max_idx_records,
                written: 0,
            },
            ext_sink: ExtSink::Mmap {
                path: ext_buf,
                mmap: ext_mmap,
                max_records: max_ext_records,
                written: 0,
            },
            level,
            filter: TraceFilter::new(),
            switch: TraceSwitch::new(false),
            last_active_epoch: 0,
            prev_regs: [0u64; 32],
            initialized: false,
            record_entry_regs: false,
            last_seq_low32: 0,
            last_pc: 0,
            truncation_warned: false,
            modules: Vec::new(),
            stats: TraceStats::default(),
        })
    }

    #[inline(always)]
    pub fn is_active(&self) -> bool {
        self.switch.is_active()
    }

    #[inline]
    pub fn set_active(&mut self, active: bool) {
        self.switch.set_active(active);
    }

    /// 暂停录制（保留已录数据与 Hook，可随时 `resume()` 继续录制）
    #[inline]
    pub fn pause(&mut self) {
        self.switch.pause();
    }

    /// 恢复录制（首条恢复指令自动重置寄存器基线，不产生暂停期间假 delta）
    #[inline]
    pub fn resume(&mut self) {
        self.switch.resume();
    }

    /// 获取可克隆的无锁开关句柄（供回调内重入或跨线程实时启停录制）
    #[inline]
    pub fn switch_handle(&self) -> TraceSwitch {
        self.switch.clone()
    }

    /// 设置当前录制关联的多模块基址表（用于离线自动解析 `libxxx.so+0xoffset`）
    pub fn set_modules(&mut self, modules: Vec<TraceModuleInfo>) {
        self.modules = modules;
    }

    /// 获取当前关联的多模块基址表
    pub fn modules(&self) -> &[TraceModuleInfo] {
        &self.modules
    }

    /// 启用后，在首条指令 (`seq == 0`) 自动把入口参数寄存器 `X0..X7` 与 `SP` 写入初始快照，
    /// 使离线 `decompile` 可直接获得全部 `arg_x0..arg_x7` 样本值并完成 bit-exact 自校验
    #[inline]
    pub fn set_record_entry_regs(&mut self, enable: bool) {
        self.record_entry_regs = enable;
    }

    #[inline]
    fn ext_remaining_capacity(&self) -> usize {
        match &self.ext_sink {
            ExtSink::Disabled => 0,
            ExtSink::Memory(buf) => buf.capacity().saturating_sub(buf.len()),
            ExtSink::Mmap {
                max_records,
                written,
                ..
            } => max_records.saturating_sub(*written),
        }
    }

    #[inline]
    pub const fn level(&self) -> TraceLevel {
        self.level
    }

    pub fn set_level(&mut self, level: TraceLevel) {
        self.level = level;
    }

    pub fn filter_mut(&mut self) -> &mut TraceFilter {
        &mut self.filter
    }

    #[inline(always)]
    pub fn should_trace(&self, pc: u64) -> bool {
        self.filter.matches(pc)
    }

    #[inline(always)]
    fn has_current_epoch_step(&self) -> bool {
        self.stats.recorded_insns > 0 && self.switch.epoch() == self.last_active_epoch
    }

    /// 热路径：极速记录（仅 PC + Opcode，无寄存器采样）
    #[inline(always)]
    pub fn record_fast(&mut self, pc: u64, opcode: u32) {
        let cur_epoch = self.switch.epoch();
        if cur_epoch != self.last_active_epoch {
            self.initialized = false;
            self.last_active_epoch = cur_epoch;
        }

        let seq = self.stats.total_insns;
        self.stats.total_insns += 1;
        self.last_seq_low32 = seq as u32;
        self.last_pc = pc;

        let level_tag = if self.stats.recorded_insns == 0 {
            match self.level {
                TraceLevel::Fast => 1u8,
                TraceLevel::RegDelta => 2u8,
                TraceLevel::Full => 3u8,
            }
        } else {
            0u8
        };

        self.push_idx(TraceRecord {
            pc,
            opcode,
            reg_diff_mask: 0,
            primary_reg_id: 0xFF,
            _reserved: [0, level_tag, 0],
            primary_reg_val: 0,
            seq_low32: seq as u32,
        });
    }

    /// 热路径：增量寄存器记录（零堆分配、零字符串格式化）
    #[inline(always)]
    pub fn record_step(&mut self, pc: u64, opcode: u32, cur_regs: &[u64; 32]) {
        // 若经历过暂停 -> 恢复，则重置寄存器增量基线，避免暂停期间的变化冒充本条指令的增量
        let cur_epoch = self.switch.epoch();
        if cur_epoch != self.last_active_epoch {
            self.initialized = false;
            self.last_active_epoch = cur_epoch;
        }

        let seq = self.stats.total_insns;
        self.stats.total_insns += 1;
        let seq32 = seq as u32;
        self.last_seq_low32 = seq32;
        self.last_pc = pc;

        let mut diff_mask: u32 = 0;
        let mut primary_reg_id: u8 = 0xFF;
        let mut primary_reg_val: u64 = 0;
        let mut has_ext: u8 = 0;

        if self.initialized {
            for i in 0..32 {
                let cur = cur_regs[i];
                if cur != self.prev_regs[i] {
                    diff_mask |= 1u32 << i;
                    if primary_reg_id == 0xFF {
                        primary_reg_id = i as u8;
                        primary_reg_val = cur;
                    } else {
                        if !matches!(self.ext_sink, ExtSink::Disabled) {
                            has_ext = 1;
                        }
                        self.push_ext(ExtRecord {
                            seq_low32: seq32,
                            kind: ExtKind::RegDeltaExtra as u8,
                            size_or_reg: i as u8,
                            _pad: [0; 2],
                            addr: 0,
                            value: cur,
                            pc,
                        });
                    }
                    self.prev_regs[i] = cur;
                }
            }
        } else {
            self.prev_regs = *cur_regs;
            self.initialized = true;
            // 仅在整条 Trace 的首条指令（recorded_insns == 0）写出入口参数寄存器快照，
            // 避免 pause -> resume 后向暂停前一条指令注入 9 个假增量
            if self.record_entry_regs && self.stats.recorded_insns == 0 {
                for i in [0usize, 1, 2, 3, 4, 5, 6, 7, 31] {
                    let cur = cur_regs[i];
                    diff_mask |= 1u32 << i;
                    if primary_reg_id == 0xFF {
                        primary_reg_id = i as u8;
                        primary_reg_val = cur;
                    } else {
                        if !matches!(self.ext_sink, ExtSink::Disabled) {
                            has_ext = 1;
                        }
                        self.push_ext(ExtRecord {
                            seq_low32: seq32,
                            kind: ExtKind::RegDeltaExtra as u8,
                            size_or_reg: i as u8,
                            _pad: [0; 2],
                            addr: 0,
                            value: cur,
                            pc,
                        });
                    }
                }
            }
        }

        // 记录首条指令的录制级别标记到 `_reserved[1]`（1=Fast, 2=RegDelta, 3=Full），用于离线检测缺失 `.ext`
        let level_tag = if self.stats.recorded_insns == 0 {
            match self.level {
                TraceLevel::Fast => 1u8,
                TraceLevel::RegDelta => 2u8,
                TraceLevel::Full => 3u8,
            }
        } else {
            0u8
        };

        self.push_idx(TraceRecord {
            pc,
            opcode,
            reg_diff_mask: diff_mask,
            primary_reg_id,
            _reserved: [has_ext, level_tag, 0],
            primary_reg_val,
            seq_low32: seq32,
        });
    }

    /// 热路径：记录内存读写事件到扩展流（零堆分配）
    #[inline(always)]
    pub fn record_mem_access(&mut self, is_write: bool, addr: u64, size: usize, value: u64) {
        let kind = if is_write {
            ExtKind::MemWrite
        } else {
            ExtKind::MemRead
        };
        self.push_ext(ExtRecord {
            seq_low32: self.last_seq_low32,
            kind: kind as u8,
            size_or_reg: size.min(255) as u8,
            _pad: [0; 2],
            addr,
            value,
            pc: self.last_pc,
        });
    }

    #[inline(always)]
    fn push_idx(&mut self, record: TraceRecord) {
        match &mut self.sink {
            TraceSink::Memory(buf) => {
                if buf.len() < buf.capacity() {
                    buf.push(record);
                    self.stats.recorded_insns += 1;
                } else {
                    self.stats.dropped_insns += 1;
                }
            }
            TraceSink::Mmap {
                mmap,
                max_records,
                written,
                ..
            } => {
                if *written < *max_records {
                    let offset = *written * size_of::<TraceRecord>();
                    // SAFETY: offset + size_of::<TraceRecord>() <= mmap.len()，unaligned 写入 packed 结构
                    unsafe {
                        let dst = mmap.as_mut_ptr().add(offset) as *mut TraceRecord;
                        ptr::write_unaligned(dst, record);
                    }
                    *written += 1;
                    self.stats.recorded_insns += 1;
                } else {
                    self.stats.dropped_insns += 1;
                }
            }
        }
    }

    #[inline(always)]
    fn push_ext(&mut self, record: ExtRecord) {
        match &mut self.ext_sink {
            ExtSink::Disabled => {}
            ExtSink::Memory(buf) => {
                if buf.len() < buf.capacity() {
                    buf.push(record);
                    self.stats.recorded_ext += 1;
                } else {
                    self.stats.dropped_ext += 1;
                }
            }
            ExtSink::Mmap {
                mmap,
                max_records,
                written,
                ..
            } => {
                if *written < *max_records {
                    let offset = *written * size_of::<ExtRecord>();
                    // SAFETY: offset + size_of::<ExtRecord>() <= mmap.len()
                    unsafe {
                        let dst = mmap.as_mut_ptr().add(offset) as *mut ExtRecord;
                        ptr::write_unaligned(dst, record);
                    }
                    *written += 1;
                    self.stats.recorded_ext += 1;
                } else {
                    self.stats.dropped_ext += 1;
                }
            }
        }
    }

    /// 记录 HLE 跳板内存/分配事件到 `trace.ext`（未激活、`Disabled`、`Fast` 级或尚无已记录指令时零开销短路）
    #[inline]
    pub fn record_hle_event(&mut self, ev: HleOpEvent) {
        if !self.is_active()
            || self.level == TraceLevel::Fast
            || matches!(self.ext_sink, ExtSink::Disabled)
            || !self.has_current_epoch_step()
        {
            return;
        }
        let seq = self.last_seq_low32;
        let pc = if ev.caller_pc != 0 {
            ev.caller_pc
        } else {
            self.last_pc
        };
        match ev.kind {
            ExtKind::HleMemcpy => {
                // 原子保证 HleMemcpy + HleMeta 成对落盘，避免仅写半条留下孤儿记录
                if self.ext_remaining_capacity() < 2 {
                    self.stats.dropped_ext += 2;
                    return;
                }
                self.push_ext(ExtRecord {
                    seq_low32: seq,
                    kind: ExtKind::HleMemcpy as u8,
                    size_or_reg: ev.subop_or_byte,
                    _pad: [0; 2],
                    addr: ev.dst,
                    value: ev.src,
                    pc,
                });
                self.push_ext(ExtRecord {
                    seq_low32: seq,
                    kind: ExtKind::HleMeta as u8,
                    size_or_reg: ev.subop_or_byte,
                    _pad: [0; 2],
                    addr: ev.dst,
                    value: ev.len,
                    pc,
                });
            }
            ExtKind::HleMemset => {
                self.push_ext(ExtRecord {
                    seq_low32: seq,
                    kind: ExtKind::HleMemset as u8,
                    size_or_reg: ev.subop_or_byte,
                    _pad: [ev.aux_subop, 0],
                    addr: ev.dst,
                    value: ev.len,
                    pc,
                });
            }
            ExtKind::HleMalloc => {
                self.push_ext(ExtRecord {
                    seq_low32: seq,
                    kind: ExtKind::HleMalloc as u8,
                    size_or_reg: ev.subop_or_byte,
                    _pad: [0; 2],
                    addr: ev.dst,
                    value: ev.len,
                    pc,
                });
            }
            ExtKind::HleFree => {
                self.push_ext(ExtRecord {
                    seq_low32: seq,
                    kind: ExtKind::HleFree as u8,
                    size_or_reg: 0,
                    _pad: [0; 2],
                    addr: ev.dst,
                    value: 0,
                    pc,
                });
            }
            ExtKind::HleSource => {
                let need_meta = ev.dst != 0 && ev.len > 255;
                if need_meta && self.ext_remaining_capacity() < 2 {
                    self.stats.dropped_ext += 2;
                    return;
                }
                self.push_ext(ExtRecord {
                    seq_low32: seq,
                    kind: ExtKind::HleSource as u8,
                    size_or_reg: ev.subop_or_byte,
                    _pad: [ev.len.min(255) as u8, ev.aux_subop],
                    addr: ev.dst,
                    value: ev.src,
                    pc,
                });
                if need_meta {
                    self.push_ext(ExtRecord {
                        seq_low32: seq,
                        kind: ExtKind::HleMeta as u8,
                        size_or_reg: 0,
                        _pad: [0; 2],
                        addr: ev.dst,
                        value: ev.len,
                        pc,
                    });
                }
            }
            _ => {}
        }
    }

    /// 将 HLE `memcpy`/`memmove`/`realloc_copy` 写入目标地址的真实字节内容按 8/4/2/1 字节粒度
    /// 同步记为 `ExtKind::MemWrite`（仅 `TraceLevel::Full` 生效，带 `caller_pc` 与 `EXT_MEM_FLAG_FROM_HLE` 标记），
    /// 使离线 `strings`/`mem`/`find`/`decompile` 均能直接看到 `.rodata` 或宿主原生源缓冲的真实内容。
    pub fn record_mem_write_slice(&mut self, dst: u64, data: &[u8], caller_pc: u64) {
        if !self.is_active()
            || self.level != TraceLevel::Full
            || matches!(self.ext_sink, ExtSink::Disabled)
            || !self.has_current_epoch_step()
            || data.is_empty()
        {
            return;
        }
        let seq = self.last_seq_low32;
        let pc = if caller_pc != 0 {
            caller_pc
        } else {
            self.last_pc
        };
        let total = data.len().min(MAX_HLE_MEM_WRITE_PAYLOAD_BYTES);
        let mut off = 0usize;
        while off < total {
            let rem = total - off;
            let chunk = if rem >= 8 {
                8
            } else if rem >= 4 {
                4
            } else if rem >= 2 {
                2
            } else {
                1
            };
            if self.ext_remaining_capacity() == 0 {
                self.stats.dropped_ext += rem.div_ceil(8) as u64;
                break;
            }
            let mut raw = [0u8; 8];
            raw[..chunk].copy_from_slice(&data[off..off + chunk]);
            self.push_ext(ExtRecord {
                seq_low32: seq,
                kind: ExtKind::MemWrite as u8,
                size_or_reg: chunk as u8,
                _pad: [EXT_MEM_FLAG_FROM_HLE, 0],
                addr: dst.wrapping_add(off as u64),
                value: u64::from_le_bytes(raw),
                pc,
            });
            off += chunk;
        }
    }

    /// 将 HLE `memset`/`bzero`/`calloc_zero` 的填充内容按 8/4/2/1 字节粒度同步记为 `ExtKind::MemWrite`（仅 `TraceLevel::Full` 生效，带 `caller_pc`）
    pub fn record_mem_fill_bytes(&mut self, dst: u64, fill: u8, len: usize, caller_pc: u64) {
        if !self.is_active()
            || self.level != TraceLevel::Full
            || matches!(self.ext_sink, ExtSink::Disabled)
            || !self.has_current_epoch_step()
            || len == 0
        {
            return;
        }
        let seq = self.last_seq_low32;
        let pc = if caller_pc != 0 {
            caller_pc
        } else {
            self.last_pc
        };
        let total = len.min(MAX_HLE_MEM_WRITE_PAYLOAD_BYTES);
        let fill8 = u64::from_le_bytes([fill; 8]);
        let mut off = 0usize;
        while off < total {
            let rem = total - off;
            let chunk = if rem >= 8 {
                8
            } else if rem >= 4 {
                4
            } else if rem >= 2 {
                2
            } else {
                1
            };
            if self.ext_remaining_capacity() == 0 {
                self.stats.dropped_ext += rem.div_ceil(8) as u64;
                break;
            }
            let val = if chunk == 8 {
                fill8
            } else {
                fill8 & ((1u64 << (chunk * 8)) - 1)
            };
            self.push_ext(ExtRecord {
                seq_low32: seq,
                kind: ExtKind::MemWrite as u8,
                size_or_reg: chunk as u8,
                _pad: [EXT_MEM_FLAG_FROM_HLE, 0],
                addr: dst.wrapping_add(off as u64),
                value: val,
                pc,
            });
            off += chunk;
        }
    }

    /// 若使用 mmap 后端，主动刷新脏页到磁盘
    pub fn flush(&self) -> EmuResult<()> {
        if let TraceSink::Mmap { mmap, .. } = &self.sink {
            mmap.flush()?;
        }
        if let ExtSink::Mmap { mmap, .. } = &self.ext_sink {
            mmap.flush()?;
        }
        Ok(())
    }

    /// 刷盘、解除内存映射并将 `.idx` / `.ext` 文件精确截断至实际写入字节数（消除尾部零填充）
    pub fn finalize(&mut self) -> EmuResult<()> {
        if !self.truncation_warned && (self.stats.dropped_insns > 0 || self.stats.dropped_ext > 0) {
            self.truncation_warned = true;
            tracing::warn!(
                target: "runidbg::trace",
                recorded_insns = self.stats.recorded_insns,
                dropped_insns = self.stats.dropped_insns,
                recorded_ext = self.stats.recorded_ext,
                dropped_ext = self.stats.dropped_ext,
                "Trace 缓冲区容量耗尽并发生截断！请增大 trace.start({{ capacity }}) 后重抓"
            );
        }
        self.flush()?;
        if matches!(self.sink, TraceSink::Mmap { .. }) {
            let old = std::mem::replace(&mut self.sink, TraceSink::Memory(Vec::new()));
            if let TraceSink::Mmap {
                path,
                mmap,
                written,
                ..
            } = old
            {
                drop(mmap);
                let exact_len = (written * size_of::<TraceRecord>()) as u64;
                let file = OpenOptions::new().write(true).open(&path)?;
                file.set_len(exact_len)?;
                if !self.modules.is_empty() {
                    if let Err(e) = write_modules_sidecar(&path, &self.modules) {
                        tracing::warn!(
                            target: "runidbg::trace",
                            path = %path.display(),
                            error = %e,
                            "写出伴生 .modules 模块表失败"
                        );
                    }
                }
            }
        }
        if matches!(self.ext_sink, ExtSink::Mmap { .. }) {
            let old = std::mem::replace(&mut self.ext_sink, ExtSink::Disabled);
            if let ExtSink::Mmap {
                path,
                mmap,
                written,
                ..
            } = old
            {
                drop(mmap);
                let exact_len = (written * size_of::<ExtRecord>()) as u64;
                let file = OpenOptions::new().write(true).open(&path)?;
                file.set_len(exact_len)?;
            }
        }
        Ok(())
    }

    /// 获取已记录的内存主索引切片（仅 Memory 后端有效）
    pub fn records(&self) -> &[TraceRecord] {
        match &self.sink {
            TraceSink::Memory(buf) => buf.as_slice(),
            TraceSink::Mmap { .. } => &[],
        }
    }

    /// 获取已记录的内存扩展事件切片（仅 Memory 后端有效）
    pub fn ext_records(&self) -> &[ExtRecord] {
        match &self.ext_sink {
            ExtSink::Memory(buf) => buf.as_slice(),
            _ => &[],
        }
    }

    /// 重置内存模式 Tracer 状态以便在池化引擎中复用到下一次调用（保留已分配容量，零重新分配）
    pub fn reset_in_memory(&mut self) {
        if let TraceSink::Memory(buf) = &mut self.sink {
            buf.clear();
        }
        if let ExtSink::Memory(buf) = &mut self.ext_sink {
            buf.clear();
        }
        self.prev_regs = [0u64; 32];
        self.initialized = false;
        self.last_active_epoch = self.switch.epoch();
        self.last_seq_low32 = 0;
        self.last_pc = 0;
        self.truncation_warned = false;
        self.stats = TraceStats::default();
    }

    /// 直接将当前已录制的 `.idx` / `.ext` 缓冲打包压缩为 `.rtrace` 单文件归档字节流
    /// （供进程内混合执行引擎 / Zygisk Companion 直接通过内存或 FD 落盘，无需临时文件）
    pub fn to_rtrace_bytes(
        &self,
        opts: &TraceArchivePackOptions,
    ) -> EmuResult<(Vec<u8>, TraceArchiveInfo)> {
        let idx_bytes: &[u8] = match &self.sink {
            TraceSink::Memory(buf) => {
                // SAFETY: TraceRecord 为 #[repr(C, packed)] 定长 POD 结构，无填充字节，切片生命周期与 self 绑定
                unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr() as *const u8,
                        buf.len() * size_of::<TraceRecord>(),
                    )
                }
            }
            TraceSink::Mmap { mmap, written, .. } => {
                &mmap[..(*written * size_of::<TraceRecord>()).min(mmap.len())]
            }
        };
        let ext_bytes: Option<&[u8]> = match &self.ext_sink {
            ExtSink::Disabled => None,
            ExtSink::Memory(buf) => {
                // SAFETY: ExtRecord 为 #[repr(C, packed)] 定长 POD 结构，无填充字节
                Some(unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr() as *const u8,
                        buf.len() * size_of::<ExtRecord>(),
                    )
                })
            }
            ExtSink::Mmap { mmap, written, .. } => {
                Some(&mmap[..(*written * size_of::<ExtRecord>()).min(mmap.len())])
            }
        };
        if opts.modules.is_empty() && !self.modules.is_empty() {
            let mut merged = opts.clone();
            merged.modules = self.modules.clone();
            return TraceArchive::pack_slices_to_vec(idx_bytes, ext_bytes, None, &merged);
        }
        TraceArchive::pack_slices_to_vec(idx_bytes, ext_bytes, None, opts)
    }

    pub fn decode_record(record: &TraceRecord) -> String {
        decode_trace_record(record)
    }

    pub fn format_ext_record(ext: &ExtRecord) -> String {
        format_ext_record(ext)
    }
}

impl Drop for BinaryTracer {
    fn drop(&mut self) {
        let _ = self.finalize();
    }
}

fn checked_mmap_bytes(max_records: usize, elem_size: usize) -> EmuResult<usize> {
    let total = max_records.checked_mul(elem_size).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Trace 容量过大导致字节数溢出: max_records={max_records}"),
        )
    })?;
    if total > isize::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Trace mmap 大小超出平台寻址上限: {total} bytes"),
        )
        .into());
    }
    Ok(total)
}

fn create_mmap_file(path: impl AsRef<Path>, total_bytes: usize) -> EmuResult<MmapMut> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    let map_len = total_bytes.max(32);
    file.set_len(map_len as u64)?;
    // SAFETY: 文件已创建并扩展到固定长度，且当前进程独占写入该映射区
    let mmap = unsafe { MmapMut::map_mut(&file)? };
    if mmap.len() < total_bytes {
        return Err(std::io::Error::other(format!(
            "mmap 实际长度 ({}) 小于请求大小 ({total_bytes})",
            mmap.len()
        ))
        .into());
    }
    Ok(mmap)
}

/// 将 BinaryTracer 挂载为 Unicorn 指令级 Code Hook
pub fn attach_code_hook<'a, D, F>(
    uc: &mut Unicorn<'a, D>,
    begin: u64,
    end: u64,
    get_tracer: F,
) -> EmuResult<UcHookId>
where
    F: FnMut(&mut D) -> &mut BinaryTracer + 'a,
{
    attach_code_hook_with_active(uc, begin, end, true, get_tracer)
}

/// 内部挂载函数：允许指定初始激活态，避免 `set_tracer_with_active(..., false)` 瞬态闪现 `active = true`
pub(crate) fn attach_code_hook_with_active<'a, D, F>(
    uc: &mut Unicorn<'a, D>,
    begin: u64,
    end: u64,
    initial_active: bool,
    mut get_tracer: F,
) -> EmuResult<UcHookId>
where
    F: FnMut(&mut D) -> &mut BinaryTracer + 'a,
{
    get_tracer(uc.get_data_mut()).set_active(initial_active);
    let hook_id = uc.add_code_hook(begin, end, move |uc, addr, size| {
        let level = {
            let tracer = get_tracer(uc.get_data_mut());
            if !tracer.is_active() || !tracer.should_trace(addr) {
                return;
            }
            tracer.level()
        };

        let mut insn_bytes = [0u8; 4];
        let opcode = if size == 4 && uc.mem_read(addr, &mut insn_bytes).is_ok() {
            u32::from_le_bytes(insn_bytes)
        } else {
            0
        };

        if level == TraceLevel::Fast {
            let tracer = get_tracer(uc.get_data_mut());
            tracer.record_fast(addr, opcode);
            return;
        }

        let mut cur_regs = [0u64; 32];
        for (slot, &reg) in cur_regs.iter_mut().zip(TRACKED_REGS.iter()) {
            *slot = uc.reg_read(reg).unwrap_or(0);
        }

        let tracer = get_tracer(uc.get_data_mut());
        tracer.record_step(addr, opcode, &cur_regs);
    })?;

    Ok(hook_id)
}

/// 为 `TraceLevel::Full` 挂载内存读写 Hook，将访存事件实时写入扩展流 `trace.ext`
pub fn attach_mem_trace_hook<'a, D, F>(
    uc: &mut Unicorn<'a, D>,
    begin: u64,
    end: u64,
    get_tracer: F,
) -> EmuResult<UcHookId>
where
    F: FnMut(&mut D) -> &mut BinaryTracer + 'a,
{
    attach_mem_trace_hook_with_active(uc, begin, end, true, get_tracer)
}

pub(crate) fn attach_mem_trace_hook_with_active<'a, D, F>(
    uc: &mut Unicorn<'a, D>,
    begin: u64,
    end: u64,
    initial_active: bool,
    mut get_tracer: F,
) -> EmuResult<UcHookId>
where
    F: FnMut(&mut D) -> &mut BinaryTracer + 'a,
{
    get_tracer(uc.get_data_mut()).set_active(initial_active);
    let hook_id = uc.add_mem_hook(
        HookType::MEM_READ | HookType::MEM_WRITE,
        begin,
        end,
        move |uc, mem_type, addr, size, value| {
            let cur_pc = uc.reg_read(RegisterARM64::PC).unwrap_or(0);
            {
                let tracer = get_tracer(uc.get_data_mut());
                if !tracer.is_active()
                    || tracer.level() != TraceLevel::Full
                    || !tracer.has_current_epoch_step()
                    || cur_pc != tracer.last_pc
                {
                    return true;
                }
            }
            let is_write = matches!(mem_type, MemType::WRITE);
            if !is_write && size > 8 {
                // Unicorn 偶发单次 16B 读回调时拆分为多条 8B 记录，避免丢失高 8 字节样本；读取失败则中止避免写入假 0
                let capped = size.min(64);
                let mut off = 0usize;
                while off < capped {
                    let chunk = (capped - off).min(8);
                    let mut buf = [0u8; 8];
                    if uc
                        .mem_read(addr.wrapping_add(off as u64), &mut buf[..chunk])
                        .is_err()
                    {
                        break;
                    }
                    let val = u64::from_le_bytes(buf);
                    let tracer = get_tracer(uc.get_data_mut());
                    tracer.record_mem_access(false, addr.wrapping_add(off as u64), chunk, val);
                    off += chunk;
                }
                return true;
            }
            let mask = match size {
                1 => 0xFFu64,
                2 => 0xFFFFu64,
                4 => 0xFFFF_FFFFu64,
                _ => u64::MAX,
            };
            let actual_val = if is_write {
                (value as u64) & mask
            } else {
                let mut buf = [0u8; 8];
                let n = size.min(8);
                if uc.mem_read(addr, &mut buf[..n]).is_ok() {
                    u64::from_le_bytes(buf) & mask
                } else {
                    0
                }
            };

            let tracer = get_tracer(uc.get_data_mut());
            tracer.record_mem_access(is_write, addr, size, actual_val);
            true
        },
    )?;

    Ok(hook_id)
}
