# Changelog

All notable changes to `runidbg` and `runidbg-zygisk` are documented in this file.

## [v0.6.0] - 2026-12-02

### Offline Analysis Engine (`runidbg-cli` / `src/tracer/*`)
- **`decompile` Known-Bits Propagation, Byte-Packing & Multi-Sample Verification**:
  - Added bit-level `KnownBits { zero, one }` propagation in `BvArena` to fold zero-extended VMP byte noise (`(uint64_t)(uint8_t)x >> 8 -> 0`) and redundant masks/shifts while preserving strict `verify=PASS` soundness (`Shl` upper-bit bounds, `Clz`/`Rbit` width guards).
  - Added contiguous 2/4/8-byte `Or`-tree packing detection and expansion into clean `out[0..N]` array assignments (`single_packed_bytes` verified byte-by-byte and aligned with `SMT-LIB2`).
  - Added `--verify-trace <ref.rtrace>` (`decompile_slice_with_refs`) to prevent `--fold-rodata` from falsely folding cross-sample dynamic bytes (such as monotonic sequence numbers or dynamic XOR masks) across differing ASLR bases without disturbing static `.rodata` or VMP bytecode constants.
- **Distributed VMP Lifting & VM-Exit Summary (`vm`)**:
  - Added `--merge-by-bcmem` to merge distributed `BR` dispatchers sharing a `bc_mem`/`bc_reg` bytecode pointer into a single unified virtual instruction timeline.
  - Added automatic `--base-reg` and `--layout` inference (scanning ARM64 GPR register-indexed loads/stores and `UBFX`/`LSR` bitfield extractions; `VmWordLayout::parse_spec` now directly accepts `[name:]<lsb>[:<width>]`).
  - Added `--elf` symbol resolution, inline VM-Exit external `BL`/`BLR` (with `ret_x0` pairing), HLE, and `SVC #0` annotations, plus a full-trace **Section 4 VM-Exit Summary Table** covering all `total_vm_steps`.
- **Multi-Trace Protocol Diff (`batch-diff`) & Exact Register Snapshots (`regs`)**:
  - Added `runidbg-cli batch-diff <dir-or-traces...> [--pc +0xoff|lib+0xoff|0xaddr] [--buf x0:x1|x0:64] [--input|--output] [--len N] [--exact-len N] [--json]` to align buffers across N ASLR-randomized traces (bounded to matching function `RET` via return-address stack, supporting read-only input buffers and HLE `memcpy`/`memset`) and classify every offset as `CONST`, `MONO` (signed 8-bit modular step), `ENUM`, or `DYN`.
  - Added `runidbg-cli regs <trace> --at <seq> [--base <hex>] [--elf <so>] [--json]` to reconstruct full pre-exec `X0..X30` / `SP` / `PC` snapshots from initial entry state + register deltas.
- **CLI Ergonomics, Inline `SVC #0`, `crypto-scan`, `strings`, `triage` & `--json`**:
  - Unified module-relative `--pc` / `--stop-at-pc` / `--dispatcher` syntax (`+0x100628` and `libfoo.so+0x100628`).
  - Added `dump --seq-range a..b` and on-demand ARM64 `SVC #0` inline decoding (`SYS_openat("/proc/self/exe", flags=0x0) = 0x3`).
  - Added `HleSource` tracking for `srand` (subop `7`) and linked `rand`/`random` taint origins back to preceding `srand(seed)`.
  - Upgraded `crypto-scan` with short-window 256-entry `CRC32 (Table)` / `CRC32C (Table)` detection (`distinct >= 2` with exact 4-byte table base alignment), ±512 function-bounded I/O buffer inference with `HleMemcpy` tracking (surfacing SHA-256/MD5 input & digest buffers), and `start_seq`/`end_seq` alongside `start_idx`/`end_idx` in `--json`.
  - Raised `strings` default `--max-len` to `2048` with accurate `[truncated]` / `"truncated"` flagging across ASCII, UTF-8, and UTF-16LE.
  - Added built-in `runidbg-cli triage <dir> [--top N] [--json]` and zero-dependency `--json` output across `taint`, `vm`, `calltree`, `crypto-scan`, `strings`, `stats`, `regs`, `batch-diff`, and `triage`.

### On-Device Android Tracer (`runidbg-zygisk` & `scripts/zygisk-trace.sh`)
- **Android 8–15 Seccomp-Safe Memory Reader (`SIGSYS` Fix)**:
  - Replaced `SYS_process_vm_readv` (#270, blocked by `SECCOMP_RET_TRAP` in Android `untrusted_app`) on `target_os = "android"` with seccomp-allowlisted `pipe2(O_CLOEXEC | O_NONBLOCK)` + 4KB page-boundary `write`/`read` kernel copy (MTE/TBI-safe, zero `SIGSYS`/`SIGSEGV`, zero persistent FDs).
- **Hit-Only Probe Mode, Trigger Filters & Live Per-Hook Hot Control**:
  - Added `"mode": "probe"` (`[PROBE]` summary log with `tid`/`LR`/`X0..X3` and safe ASCII C-string preview, zero emulation overhead, independent of trace `max_hits`).
  - Added pre-emulation register filters (`"filter": "w2 != 0x01000003"`), per-register dedup (`"unique_reg": "w2"`), per-hook `"max_hits"`, and fault-safe memory/string trigger filters (`"mem_filter": "[x1+0] != 0x30"`, `"str_reg"` + `"str_contains"` / `"str_filter": "x0 contains /api/order"` up to 2048B) guarded by `ActiveHookGuard` against reentrancy.
  - Extended hot control files (`256B` limit) with live per-hook commands without restarting the app: `probe <pat>`, `trace <pat>`, `enable <pat>`, `disable <pat>` (with `+`/`_` pattern normalization, automatic replay onto late `dlopen`/`RegisterNatives` hooks, and full revert on control file deletion).
- **Nested Hook Absorption Telemetry**:
  - Both Unicorn and QBDI backends now count sibling/inner hooks absorbed inside an outer trace and record `absorbed=inner:2` in `.rtrace` `note`, logcat, and `runidbg-cli triage`.
- **APatch / Zygisk Next Companion Survival & One-Command Helper Script**:
  - Preserved pre-connected Companion FDs on USAP (`fds_to_ignore == NULL`) with `(st_dev, st_ino)` + `S_IFSOCK`/`SOCK_STREAM` + `poll` survival checks in `postAppSpecialize`.
  - Added fixed logcat marker `[RUNIDBG_TRACE_DIR] <dir> (mode=...)` and atomic `latest_dir.txt` on app-cache fallback.
  - Added [`scripts/zygisk-trace.sh`](./scripts/zygisk-trace.sh) (`clean` / `start` / `stop` / `reset` / `probe` / `trace` / `enable` / `disable` / `cmd` / `pull` via binary-safe `adb exec-out` with mtime dedup / `launch` / `status` / `triage`), verified on macOS Bash 3.2 and GNU Bash.

## [v0.5.4] - 2026-12-01
- Replaced unmapped `0xdead0000` sentinel with executable ARM64 landing pad `runidbg_emulation_return_sentinel` + per-thread `ReturnSentinelAnchor`, fixing `SIGSEGV` on native libraries escaping Unicorn/QBDI via `sigaction` + `SVC tgkill` + native `siglongjmp`.
- Added `status=NONLOCAL_NATIVE_RETURN` trace metadata and immediate QBDI VM poisoning on non-local return.

## [v0.5.3] - 2026-12-01
- Dynamic PAC/BTI HWCAP gating via `getauxval(AT_HWCAP/AT_HWCAP2)`, fixing `SIGILL` on ARMv8.0–8.2 devices without hardware PAC.
- Short-function boundary detection and ±127 MiB near-branch-island 4B/8B inline hooks (`good64`), 128-bit dual-hash Bloom pruning in QBDI C++ shim, and 16-slot direct-mapped symbol cache.

## [v0.5.2] - 2026-12-01
- Added optional QBDI AArch64 LLVM MCJIT DBI backend (`runidbg-zygisk-qbdi`, per-hook `"backend": "unicorn" | "qbdi"` override) alongside Unicorn 2.1.
