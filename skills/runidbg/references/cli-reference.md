# runidbg v0.6.1 Offline CLI & MCP Reference

All offline subcommands read both raw `<trace.idx|.trace>` (+ sibling `.ext` / `.modules`) and single-file compressed `.rtrace` archives transparently. Most analysis subcommands support `--json` for scriptable / AI-agent pipelines.

Global flags (must precede the subcommand):
```bash
runidbg-cli [--log-level trace|debug|info|warn|error] [--log-format compact|json] <subcommand> ...
```

---

## 1. Macro Triage & Structural Discovery

```bash
# Batch-triage a directory of traces (insns, unique PCs, ext events, inline SVCs, crypto hits, absorbed hooks)
runidbg-cli triage ./traces/ [--elf ./libtarget.so] [--top 20] [--json]

# Detect crypto windows (AES S-Box/T-Table, SHA-256, MD5, SM3, SM4, Simon-128, RC4 256B-State, CRC32/CRC32C tables)
# Also infers function-bounded I/O buffers (±512 insns, including HLE memcpy)
runidbg-cli crypto-scan run.rtrace [--elf ./libtarget.so] [--json]

# Chronological call hierarchy (slice multi-million-instruction traces into phase intervals)
runidbg-cli calltree run.rtrace --max-depth 5 --min-insns 2000 [--elf ./libtarget.so] [--json]

# Ranked function table (calls, insns, arg/return snapshots, JNI/HLE identification)
runidbg-cli funcs run.rtrace --elf ./libtarget.so --sort insns --top 30

# Top hot PCs and BL targets (spot CFF dispatchers & hot loops)
runidbg-cli stats run.rtrace --elf ./libtarget.so --top 20 [--json]

# Scan memory-written or read strings (ASCII / UTF-8 / UTF-16LE, default max-len 2048)
# Use --final-only / --dedup-addr to suppress RC4 S-Box swap & in-place buffer churn
runidbg-cli strings run.rtrace --only-writes --min-len 4 [--final-only] [--dedup-addr] [--utf16] [--filter "http"] [--seq-range a..b] [--limit 100] [--json]
```

---

## 2. Targeted Inspection: `regs`, `mem`, `search`, `dump`

Module-relative addresses work across `--pc`, `--stop-at-pc`, and `--dispatcher`:
- `+0x100628` (first module in `.modules`)
- `libtarget.so+0x100628` (explicit module — **recommended in multi-module traces**)
- `0x40100628` (absolute guest address)

```bash
# Full pre-exec register snapshot (X0..X30, SP, PC) at any instruction sequence number
runidbg-cli regs run.rtrace --at 153618 [--elf ./libtarget.so] [--json]

# Reconstruct guest memory at a specific seq (hexdump, hex, or binary export)
runidbg-cli mem run.rtrace --addr 0x50006470 --len 64 --at 1820000 --hexdump
runidbg-cli mem run.rtrace --addr 0x50006470 --len 64 --at 1820000 --out buf.bin

# Search by PC, memory address history, register value, ASCII string, or raw byte pattern
runidbg-cli search run.rtrace --pc libtarget.so+0x1637bc --limit 20
runidbg-cli search run.rtrace --addr 0x50005406 --len 8 --only-writes [--no-hle] [--seq-range a..b]
runidbg-cli search run.rtrace --ascii "8404" --only-writes --limit 10
runidbg-cli search run.rtrace --bytes b6098172a8d69f5e --only-writes
runidbg-cli search run.rtrace --val 0xdeadbeef --limit 20

# Disassemble a bounded instruction range with register deltas, memory R/W, and inline ARM64 SVC #0 decoding
runidbg-cli dump run.rtrace --seq-range 2430..2445 [--opcode]
```

---

## 3. Taint, Bounded Decompile v2, & Custom VM Lifting

```bash
# Backward taint (trace output buffer or register back to inputs & HLE rand()/srand()/clock origins)
runidbg-cli taint run.rtrace --mode backward --addr 0x50006470 --len 8 --from-seq 150000 --at 187620 [--json]
runidbg-cli taint run.rtrace --mode backward --reg x28 --from-seq 220000 --at 243958

# Forward taint (trace known input/key forward to all consumers & sinks)
runidbg-cli taint run.rtrace --mode forward --addr 0x50001000 --len 16 --at 5000

# Dynamic slice decompiler v2 (1..64B, Known-Bits folding, byte-packing expansion, NEON/AES, MBA, SMT-LIB2)
# Always pass --verify-trace <ref.rtrace> when using --fold-rodata on dynamic paths; pass --elf to fold .rodata directly!
runidbg-cli decompile run.rtrace \
  --addr 0x7878469728 --len 8 --from-seq 183509 --at 187620 \
  --fold-rodata [--elf ./libtarget.so[@0xbase]] --verify-trace ref_run.rtrace [--fn slice_fn] [--smt2] [--out slice.c]

# Custom VM analysis: merge distributed BR dispatchers sharing bc_mem, auto-infer --base-reg & --layout,
# annotate inline VM-Exit external BL/BLR/HLE/SVC calls, and print full Section 4 VM-Exit summary table
runidbg-cli vm run.rtrace --seq-range 183509..187620 --merge-by-bcmem [--elf ./libtarget.so] --limit 15 [--json]

# Explicit VM lifting with confirmed regfile base & 32-bit instruction word bitfield layout ([name:]lsb[:width])
runidbg-cli vm run.rtrace --seq-range 183509..187620 \
  --dispatcher libtarget.so+0x75cc0 --base-reg x19 --reg-count 16 \
  --layout 6:6,12:5,17:5,22:5,27:5 --limit 30
```

---

## 4. Multi-Trace Diffing (`diff` & `batch-diff`)

```bash
# 2-run diff with optional diff-taint linkage onto target output buffer (use --freeze-layout during capture)
runidbg-cli diff run_a.rtrace run_b.rtrace --target-addr 0x50006850 --len 32

# N-run ASLR-safe protocol buffer alignment & byte classification (CONST / MONO / ENUM / DYN)
# Aligns at function entry (--input) or matching RET (--output) across N traces
runidbg-cli batch-diff ./traces/ --pc +0xed0b4 --input --exact-len 90 --len 90 [--json]
runidbg-cli batch-diff run1.trace run2.trace run3.trace --pc libtarget.so+0x1637bc --buf x1:x3 --input --len 288
```

---

## 5. Archiving, Assembler, Coverage Export, UI & GDB

```bash
# Pack raw .idx/.trace + .ext + .modules into single-file compressed .rtrace
runidbg-cli pack run.trace --base 0x40000000 --note "sign call" --out run.rtrace
runidbg-cli unpack run.rtrace --info

# Built-in zero-dependency good64 ARM64 assembler + disassembler verification
runidbg-cli asm "paciasp; ubfx x0, x1, #4, #8; autiasp; ret" --pc 0x40001000

# Export executed basic-block coverage scripts for IDA Pro / Binary Ninja (prunes OLLVM BCF dead blocks)
runidbg-cli export-ida run.rtrace --out ida_cov.py
runidbg-cli export-bn  run.rtrace --out bn_cov.py

# Embedded interactive Web UI & GDB RSP server
runidbg-cli ui run.rtrace --listen 127.0.0.1:8088 --open
runidbg-cli debug --tape sign_tt.rtape --checkpoint after_init --listen 127.0.0.1:1234
```

---

## 6. MCP Server (41 Tools for Direct AI Agent Control)

Start via stdio or Streamable HTTP:
```bash
runidbg-cli mcp --cwd .
runidbg-cli mcp --http 127.0.0.1:8090 --cwd .
```
Tool groups:
- **Lifecycle & Execution**: `emu_create`, `emu_load`, `emu_jni_onload`, `emu_exports`, `emu_call`, `emu_eval_js`
- **DEX & JNI**: `emu_load_dex`, `emu_dex_class_info`, `emu_jni_set_field`, `emu_jni_call_native`
- **Inspection & Assembler**: `emu_regs`, `emu_mem_read`, `emu_mem_scan`, `emu_disasm`, `emu_asm`
- **Offline Trace Analysis**: `emu_trace_call`, `trace_inspect`, `trace_strings`, `trace_funcs`, `trace_calltree`, `trace_crypto_scan`, `trace_taint`, `trace_decompile`, `trace_mem`, `trace_query`, `trace_diff`, `trace_vm_analyze`, `emu_hook_capture`
- **`.rtape` & Time-Travel**: `emu_save_tape`, `emu_load_tape`, `emu_seek_tape`, `tape_info`, `tt_record_start`, `tt_record_stop`, `tt_open`, `tt_seek`, `tt_reverse_watch`, `tt_mem_read`, `tt_close`
- **Diagnostics**: `emu_diag_missing`, `emu_last_crash`
