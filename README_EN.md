<div align="center">

# runidbg

**High-Performance Android ARM64 `.so` Emulator, Binary Tracer, Taint Analyzer & Time-Travel Debugger in Pure Rust**

`Rust + unidbg + ... = runidbg`

<p>
  <a href="https://github.com/tiwe0/runidbg/releases/latest"><img src="https://img.shields.io/badge/release-v0.6.1-FF6B2C?style=flat-square" alt="Release v0.6.1" /></a>
  <img src="https://img.shields.io/badge/Rust-2021-E6522C?style=flat-square&logo=rust&logoColor=white" alt="Rust 2021" />
  <img src="https://img.shields.io/badge/Target-Android%20ARM64-34D399?style=flat-square&logo=android&logoColor=white" alt="Android ARM64" />
  <img src="https://img.shields.io/badge/License-MIT-64748B?style=flat-square" alt="MIT License" />
</p>

<p>
  <a href="./README.md">简体中文</a> &nbsp;·&nbsp;
  <strong>English</strong> &nbsp;·&nbsp;
  <a href="./CHANGELOG.md">Changelog</a> &nbsp;·&nbsp;
  <a href="./docs/GUIDE.md">Full Guide (中文)</a> &nbsp;·&nbsp;
  <a href="./skills/runidbg/SKILL.md">AI Agent Skill</a> &nbsp;·&nbsp;
  <a href="https://github.com/tiwe0/runidbg/releases">Downloads</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/runidbg-features-en-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/runidbg-features-en-light.png" />
  <img src="./docs/assets/runidbg-features-en-dark.png" alt="runidbg Core Features Overview" width="100%" />
</picture>

</div>

<br />

## Highlights

- **Pure-Rust Zero-JVM Speed** — `77 ms` cold start (`22.6×`), `21.7 MB` single-worker RSS (`-82%` RAM), shipped as a single binary.
- **Zygisk In-Process 1:1 Zero-Copy Hybrid Tracer (`runidbg-zygisk`, v0.5.1)** — Compact **1.3 MB** flashable module (Magisk / KernelSU / APatch Zygisk API v4, 16KB page-aligned) that routes a live Android app's target `.so` and its app-private `DT_NEEDED` dependencies (including Split APKs, auto-excluding C++ runtime DSOs like `libc++_shared.so`) through Unicorn 2.1 `arch_aarch64`, while `libc`/`libart`/`JNIEnv`/kernel `SVC #0` transparently escape to the real Android runtime — with pure-Rust `good64` BTI/PAC inline hooks, Shadow Pristine Pages defeating `.text` CRC checks, isolated ShadowCallStack `X18`, same-thread re-entrancy & C++ `__cxa_guard_acquire` rollback protection (`skip_reentrant` / `skip_hits`), optional `/proc/self/maps|smaps|status` Stealth filter, and Root Companion streaming `.rtrace` output (auto-embedding the multi-module base map).
- **4 Pluggable ARM64 Backends** — Switch cleanly between `Unicorn 2.1` (full Trace / Hook / GDB) and `Dynarmic JIT` / `Linux KVM` / `macOS Hypervisor` (up to `480×` compute speedup).
- **Complete Android Native Runtime** — Full ELF dynamic linker, `110+` HLE stubs, coalescing free-list heap, JNI 1.6, in-memory APK loader, `DeviceProfile` presets, isolated dual-stream RNG & offline-safe Socket/epoll.
- **Zero-Copy Tracer, Multi-Module Map, Offline `strings`/`funcs`, Taint & `decompile` v2** — `17.03M insns/s` dual-stream `.idx/.ext` plus **`pack`/`unpack` single-file `.rtrace` archives** that auto-embed the multi-module base map (`libxxx.so+0xoffset` with no manual `--base`) and optional 32-bit raw ARM64 machine code (`dump --opcode`); **offline `strings` scanner** (streaming ASCII / UTF-8 / UTF-16LE across writes, reads, and overwritten transient buffers) and **`funcs` function identifier** (ELF symbol resolution via `--elf`, BL/BLR/BLRAA/prologue, JNI 1.6 vtable & HLE recognition, crypto linkage, sample args/ret); pure-Rust byte-granular forward/backward taint slicing (`--from-seq` / `--stop-at-pc` / `--stop-mem` & `[ORIGIN: HLE ...]`); **`decompile` v2** (1..64B multi-output joint CSE, `LOAD_LE`, NEON & ARMv8-CE AES → self-verified pseudo-C & SMT-LIB2); SIMD scanning (`22.95 GB/s`), `mem` reconstruction & dual-run diff-taint linkage.
- **Built-In `good64` Zero-Dep ARM64 Assembler & Relocator** — Covers 99% of practical Android ARM64 instructions (bitfields, LSE atomics, sysregs, PAC/BTI, scalar FP, 128-bit NEON & AES), with 4B/16B/20B Inline Hook trampolines and multi-pass PC-relative instruction relocation as a lightweight pure-Rust Keystone replacement.
- **OLLVM & Bytecode VM Assistant** — Auto-detects dispatch loops, 4B/8B jump tables, bytecode PCs, handler distributions & relocated regfile diffs (with `--seq-range` windowing), paired with live `watchRegfile` and word decoding.
- **`.rtape` Time-Travel Debugging** — Sparse 4KB dirty-page checkpoints & 4-backend relay (fast boot on Hyper/Dynarmic → record on Unicorn), bit-exact JS-free replay & reverse GDB watchpoints.
- **QuickJS Scripting & Built-In Multi-Core RPC** — Zero-config Frida-style hooks with `runidbg.d.ts`; out-of-the-box `tokio + axum` lock-free worker pool (`1,141 QPS`), hot reload, `/metrics` & embedded dark Web UI (with `Functions`, `Strings` & `Opcode` toggle).
- **Built-In MCP AI Reversing Loop** — Native stdio & Streamable HTTP server with **41 tools** (including `trace_strings`, `trace_funcs`, `emu_asm`, `trace_decompile`, `trace_mem` & `trace_diff` taint linkage), `EnvDiag` auto-patcher & lightweight DEX index for Claude / Cursor / Codex.

---

## Quick Start

Download prebuilt binaries from [GitHub Releases](https://github.com/tiwe0/runidbg/releases/latest) (`macOS arm64` / `Linux x86_64 & arm64` / `Windows x86_64`), or build from source with `cargo build --release --bin runidbg-cli`:

```javascript
// sign.js — emulate an Android ARM64 .so and expose a leak-free RPC endpoint
const emu = Emu.create({ device: "pixel8pro", packageName: "com.example.app" });
const mod = emu.load("./libtarget.so");
emu.jniOnLoad(mod);

rpc.exports = {
  sign: (s) => emu.jni.withLocalFrame(() =>
    emu.jni.getString(emu.call(mod.base + 0x12340, emu.jni.envPtr, 0, emu.jni.newString(s)))
  ),
};
```

```bash
runidbg-cli run       sign.js                                      # Run script
runidbg-cli serve     sign.js --workers auto --allow-reload        # Start multi-core RPC server
runidbg-cli asm       "paciasp; ubfx x0, x1, #4, #8; ret"          # Built-in good64 ARM64 assembler
runidbg-cli dump       trace.rtrace --seq-range 0..100 --opcode                     # Auto module+offset, 32-bit opcode & inline SVC #0 decode
runidbg-cli regs       trace.rtrace --at 1024 --json                                # Reconstruct full X0..X30 / SP / PC snapshot at any seq
runidbg-cli strings    trace.rtrace --min-len 4 --utf16 --filter "http" --json      # Offline ASCII/UTF-8/UTF-16LE string scan (2048B default)
runidbg-cli funcs      trace.rtrace --elf ./libtarget.so --top 30                   # Function / JNI / HLE / crypto discovery
runidbg-cli taint      trace.rtrace --mode backward --addr 0x50006470 --stop-at-pc +0x100628 --json
runidbg-cli decompile  trace.rtrace --addr 0x50006470 --len 16 --fold-rodata --verify-trace ref.rtrace --smt2
runidbg-cli vm         trace.rtrace --merge-by-bcmem --elf ./libtarget.so --json    # Merge distributed VMP, auto --layout & VM-Exit summary
runidbg-cli batch-diff ./traces/ --pc libtarget.so+0x100628 --buf x0:x1 --input --json  # Multi-trace ASLR-safe protocol diff (CONST/MONO/ENUM/DYN)
runidbg-cli triage     ./traces/ --json                                             # Batch .rtrace triage with crypto & absorbed-hook tags
runidbg-cli pack       trace.idx --base 0x40000000 --out trace.rtrace               # Trim zero-pad & pack single-file .rtrace
runidbg-cli mem        trace.rtrace --addr 0x50006170 --len 576 --at 1820000        # Reconstruct memory at any seq
runidbg-cli ui         session.rtape --open                                         # Dark Web UI Time-Travel Cockpit
runidbg-cli mcp        --cwd .                                                      # Launch MCP server (41 tools)
```

---

## `runidbg-zygisk`: On-Device 1:1 Zero-Copy Hybrid Tracing (v0.6.1 · Unicorn + Optional QBDI)

When a target `.so` is guarded by deep Android environment checks (Binder, Keystore/TEE, device fingerprinting, or intricate JNI callbacks) that are costly to stub offline, `runidbg-zygisk` brings the `runidbg` engine directly inside the live Android app process: **only the target `.so` and its app-private `DT_NEEDED` dependencies (including Split APKs) execute inside Unicorn 2.1 over a 1:1 zero-copy view of real process memory, while `libc`/`libart`/`JNIEnv` calls and `SVC #0` syscalls transparently escape to the real Android runtime and kernel**.

```mermaid
flowchart LR
    App["Live Android App Thread"] --> Hook["good64 BTI/PAC Inline Hook"]
    Hook -->|"hits <= max_hits"| UC["Unicorn 2.1 (1:1 Zero-Copy)<br/>Target .so + App-Private DT_NEEDED"]
    Hook -->|"hits > max_hits fallback"| Orig["good64 Relocated Original"]
    UC <-->|"Native Escape + Auto HLE"| Native["Real Android Runtime<br/>libc / libart / JNIEnv"]
    UC <-->|"Raw SVC #0 Passthrough"| Kernel["Real Android Kernel<br/>Stealth /proc/self/maps, smaps, status"]
    UC -->|"Streaming .rtrace"| CLI["Desktop runidbg-cli<br/>stats / taint / decompile / vm / ui"]
```

### Key Engineering Highlights

| Area | Details |
| :--- | :--- |
| **Compact & Compliant (1.3 MB Zip)** | **Zygisk API v4** module for Magisk / KernelSU / APatch; exports strictly 2 dynamic symbols (`zygisk_module_entry`, `zygisk_companion_entry`) and links only `libc`/`libdl`/`liblog`; all `PT_LOAD` segments `0x4000` (**Android 15 16KB page-aligned**); non-target apps, `app_zygote`, and `system_server` immediately unload via `DLCLOSE_MODULE_LIBRARY` with zero footprint |
| **Android 15 Hardware Compatibility** | `UC_CPU_ARM64_MAX` (ARMv8.1 `crc32b`, LSE, NEON, AES); demand-paged 1:1 zero-copy router supports **Scudo TBI (`0xb400...`)** and MTE-tagged pointers; pure-Rust `good64` (zero C++ Dobby dependency) handles `bti`, `paciasp`/`pacibsp -> bti jc`, and `ret x16`; isolated 256 KiB guarded emulation stack (`PROT_NONE`) + 16 KiB isolated `X18` ShadowCallStack |
| **Stealth & Automatic Interception** | `Arc` **Shadow Pristine Pages** serve unpatched `.text` bytes to Unicorn (defeating self-CRC/integrity checks); atomic 8-byte `libdl.so` `.rela.plt` GOT hooks for late `dlopen` + atomic `JNIEnv->RegisterNatives` vtable hook; optional `SVC #0` stealth filter for `/proc/self/maps\|smaps\|status` (`TracerPid: 0`) |
| **Seamless Desktop Analysis Loop** | Pre-seeded Android 15 Bionic IFUNC/FORTIFY & `dladdr` HLE (`HleMalloc`/`HleMemcpy`/`HleMemset`/`HleFree`/`HleSource`, plus `full`-mode `MemWrite` payload recording with `caller_pc` for `memcpy`/`memmove`/`memset`); zero-restart live recording control switch (`start_paused` + `echo start/stop/reset > /data/adb/runidbg/control`); same-thread re-entrancy & C++ `__cxa_guard_acquire` rollback protection (`skip_reentrant` / `skip_hits`) + automatic exclusion of `libc++_shared.so`; Root Companion streams 64 KiB `.rtrace` chunks (auto-embedding the multi-module base map) atomically to `/data/local/tmp/runidbg/` (falling back to `<app_data_dir>/cache/runidbg/` when `exemptFd` is unavailable), ready for `runidbg-cli strings` / `funcs` / `taint` / `decompile` / `vm` / `ui` |

### 3-Step On-Device Quick Start

1. **Flash the module**: Download `runidbg-zygisk-v0.6.1.zip` (1.3 MB, standard Unicorn) or `runidbg-zygisk-qbdi-v0.6.1.zip` (2.8 MB, Unicorn + QBDI dual-backend with per-hook `"backend"`, `"mode": "probe"`, and register/memory/string trigger filters) from [GitHub Releases](https://github.com/tiwe0/runidbg/releases/latest) (or build from source with `./scripts/build-zygisk.sh [--with-qbdi]`), flash in Magisk / KernelSU / APatch, and reboot.
2. **Edit `/data/adb/runidbg/config.json`** (root-only, fetched via Companion; leave `package_name` empty to keep the module dormant; set `start_paused: true` to wait for a manual `start` toggle):
   ```json
   {
     "package_name": "com.example.target",
     "target_libs": ["libtarget.so"],
     "auto_include_app_deps": true,
     "extra_emulate_libs": [],
     "force_native_libs": [],
     "hooks": [
       "libtarget.so!JNI_OnLoad",
       "libtarget.so+0x120be0"
     ],
     "trace_level": "full",
     "max_insns": 500000,
     "skip_hits": 0,
     "max_hits": 4,
     "skip_reentrant": true,
     "max_reentry_depth": 8,
     "stealth": true,
     "start_paused": false,
     "control_file": "",
     "output_dir": "/data/local/tmp/runidbg"
   }
   ```
3. **Live hot-switching (global pause/resume & per-hook probe/trace) & one-command pull + triage**:
   ```bash
   # Helper script auto-handles both Root Companion output_dir and APatch app-cache fallback
   scripts/zygisk-trace.sh launch                           # Clean old traces and launch target app
   scripts/zygisk-trace.sh probe '*'                        # Switch all hooks to hit-only probe mode (zero restart)
   scripts/zygisk-trace.sh trace +0x120be0                  # Switch target hook back to full .rtrace recording
   scripts/zygisk-trace.sh stop                             # Pause recording (native passthrough, zero max_hits consumed)
   scripts/zygisk-trace.sh reset                            # Reset hit/dedup counters and start recording
   scripts/zygisk-trace.sh triage                           # Binary-safe adb exec-out pull + runidbg-cli triage
   ```

> Verified end-to-end on real **Android 15 (SDK 35, APatch + Zygisk Next 1.5.2)** hardware: Scudo TBI + Bionic IFUNC + live `SVC #0` probe bit-exact decompilation (`verify=PASS`), plus live injection into `com.android.settings` hooking `/system/lib64/libz.so!crc32` (`paciasp` prologue + hardware `crc32b`) and `inflateInit2_` across concurrent threads with zero crashes and seamless post-`max_hits` native fallback. See the [Full Guide §11](./docs/GUIDE.md#11-runidbg-zygisk-真机进程内混合-tracev051).

---

## Benchmarks

> First three rows: Apple Silicon (10-core ARM64) apples-to-apples benchmark on the same ~2 MB stripped `.so` with 100% identical outputs. Fourth row: `libzstd` across `runidbg` backends (including nested Linux ARM64 KVM; see the [Full Guide (中文)](./docs/GUIDE.md)).

| Benchmark | Baseline (`Java unidbg` / `Unicorn`) | Rust `runidbg` | Improvement |
| :--- | ---: | ---: | :---: |
| Cold Start (ELF Load + `JNI_OnLoad`) | `unidbg` 1,738 ms | **77 ms** | **22.6×** |
| HTTP RPC (1 worker / 10 workers) | `unidbg` 255 QPS · 122 MB | **629 QPS · 21.7 MB** / **1,141 QPS** | **2.47×–4.48× · -82% RSS/worker** |
| Full-Module Trace (`fast` mmap) | `unidbg` 0.15M insns/s | **17.03M insns/s** | **114×** |
| Compute Backends (ZSTD 256KB × 20) | `runidbg` Unicorn 24.96 s | **Dynarmic 245 ms · KVM 105 ms · Hyper 52 ms** | **Up to 480×** |

> `runidbg` focuses on **Android ARM64** speed, offline analysis, and production serving. If you need **ARM32** or **iOS Mach-O**, consider the battle-tested [**unidbg**](https://github.com/zhkl0228/unidbg).

---

## Documentation

| Document | Covers |
| :--- | :--- |
| [**Full Guide (中文)**](./docs/GUIDE.md) | Backend builds & signing, `runidbg-zygisk` on-device hybrid tracing, QuickJS API, `good64` assembler & Inline Hook, Trace / Taint / Slice-to-C / Diff / VM, `.rtape` time-travel & GDB RSP |
| [**AI Agent Skill**](./skills/runidbg/SKILL.md) | Standard `v0.6.1` agent skill package for Antigravity / Claude / Cursor / Codex (`npx skills add tiwe0/runidbg`), covering offline/on-device tracing, VMP & crypto playbooks, and 41 MCP tools |
| [**GitHub Releases**](https://github.com/tiwe0/runidbg/releases) | Prebuilt desktop binaries for all platforms, `runidbg-zygisk` flashable zip + `SHA256SUMS.txt` |

---

## Contributing & Acknowledgements

Incompatible Android ARM64 `.so` samples (with credentials redacted) and minimal reproduction scripts are warmly welcomed via Issues & PRs. Run `cargo test` and `cargo test -p runidbg-zygisk` to execute the full test suite (`177` tests on macOS ARM64: `153` root + `24` `runidbg-zygisk`).

Special thanks to [**unidbg**](https://github.com/zhkl0228/unidbg) (`zhkl0228`) for pioneering hand-crafted Android/iOS emulation in the pre-AI era, as well as [Unicorn Engine](https://github.com/unicorn-engine/unicorn), [Dynarmic](https://github.com/merryhime/dynarmic), [QuickJS](https://bellard.org/quickjs/) / `rquickjs`, `goblin`, and `bad64`.

> **Disclaimer**: This project is intended strictly for binary security research, reverse-engineering education, benchmarking, and authorized security testing. Any unlawful or unauthorized use is strictly prohibited; users assume full legal responsibility.
