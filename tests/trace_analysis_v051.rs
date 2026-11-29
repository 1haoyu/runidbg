//! v0.5.1 离线 Trace 多模块地址表、原始机器码、字符串自动扫描与函数识别全链路集成测试

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use runidbg_arm64_emu_tracer::good64::assemble;
use runidbg_arm64_emu_tracer::loader::trampoline::HleBuiltin;
use runidbg_arm64_emu_tracer::tracer::{
    decode_instruction_with_options, decode_modules_meta, encode_modules_meta,
    jni_method_name_by_offset, BinaryTracer, FuncIdentifyOptions, FuncSortBy, StringScanOptions,
    StringSortBy, TraceArchive, TraceArchivePackOptions, TraceLevel, TraceModuleInfo, TraceReader,
};
use runidbg_arm64_emu_tracer::{AndroidEmulator, CpuBackend};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "runidbg_v051_{tag}_{}_{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// 构造一段真实 ARM64 机器码并在 Unicorn 中完整录制（含双模块、BL/BLR、JNIEnv 样式调用、HLE memcpy、临时覆写字符串、UTF-16LE 与 SHA-1 常量）
fn record_rich_analysis_trace(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let dir = make_temp_dir(tag);
    let idx_path = dir.join("rich.idx");
    let ext_path = dir.join("rich.ext");
    let rtrace_path = dir.join("rich.rtrace");

    let mut emu = AndroidEmulator::builder().build().unwrap();

    // 两个独立模拟模块区域：libalpha.so @ 0x4000_0000 (0x4000B) 与 libbeta.so @ 0x4100_0000 (0x4000B)
    let mod_alpha = 0x4000_0000u64;
    let mod_beta = 0x4100_0000u64;
    let data_buf = 0x4200_0000u64;
    let copy_buf = 0x4200_1000u64;
    let utf16_buf = 0x4200_2000u64;
    let jni_env_ptr = 0x4200_3000u64;
    let jni_vtable_ptr = 0x4200_3100u64;
    let jni_stub_pc = 0x4200_4000u64;

    emu.cpu_mut()
        .mem_map(mod_alpha, 0x4000, unicorn_engine::unicorn_const::Prot::ALL)
        .unwrap();
    emu.cpu_mut()
        .mem_map(mod_beta, 0x4000, unicorn_engine::unicorn_const::Prot::ALL)
        .unwrap();
    emu.cpu_mut()
        .mem_map(data_buf, 0x8000, unicorn_engine::unicorn_const::Prot::ALL)
        .unwrap();

    // 注册一个真实 HLE memcpy 跳板
    let memcpy_pc = emu
        .register_hle_builtin("memcpy", HleBuiltin::Memcpy)
        .unwrap();

    // 布置一个模拟 JNIEnv 虚表（slot 167 = 0x538 = NewStringUTF 指向未追踪区的简单 ret 桩）
    emu.cpu_mut()
        .mem_write(jni_env_ptr, &jni_vtable_ptr.to_le_bytes())
        .unwrap();
    emu.cpu_mut()
        .mem_write(jni_vtable_ptr + 0x538, &jni_stub_pc.to_le_bytes())
        .unwrap();
    let stub_code = assemble("mov x0, #0x1234; ret", jni_stub_pc).unwrap();
    emu.cpu_mut().mem_write(jni_stub_pc, &stub_code).unwrap();

    // libbeta.so+0x200: 带标准序言 + SHA-1 常量 0x67452301 / 0xEFCDAB89 的子函数（通过 BLR 调用）
    let beta_fn_pc = mod_beta + 0x200;
    let beta_asm = "\
        paciasp;\n\
        stp x29, x30, [sp, #-16]!;\n\
        mov x29, sp;\n\
        movz w9, #0x2301;\n\
        movk w9, #0x6745, lsl #16;\n\
        movz w10, #0xab89;\n\
        movk w10, #0xefcd, lsl #16;\n\
        eor w0, w0, w9;\n\
        add w0, w0, w10;\n\
        ldp x29, x30, [sp], #16;\n\
        autiasp;\n\
        ret;\n";
    let beta_bytes = assemble(beta_asm, beta_fn_pc).unwrap();
    emu.cpu_mut().mem_write(beta_fn_pc, &beta_bytes).unwrap();

    // libalpha.so+0x300: 被 BL 直接调用的辅助函数，往 data_buf 写入两个前后覆写的字符串与 UTF-16LE 字符串
    let helper_pc = mod_alpha + 0x300;
    let helper_asm = "\
        stp x29, x30, [sp, #-16]!;\n\
        mov x29, sp;\n\
        mov x1, x0;\n\
        // 先写入 'TEMP_KEY' (0x59454b5f504d4554) + NUL，稍后会被 'LIVE_URL' 覆写，验证抢救机制！\n\
        mov x2, #0x59454b5f504d4554;\n\
        str x2, [x1];\n\
        strb wzr, [x1, #8];\n\
        // 再覆盖为 'https://api.runidbg.dev\\0'\n\
        mov x2, #0x2f2f3a7370747468;\n\
        str x2, [x1];\n\
        mov x2, #0x696e75722e697061;\n\
        str x2, [x1, #8];\n\
        mov x2, #0x007665642e676264;\n\
        str x2, [x1, #16];\n\
        mov x0, #0x42;\n\
        ldp x29, x30, [sp], #16;\n\
        ret;\n";
    let helper_bytes = assemble(helper_asm, helper_pc).unwrap();
    emu.cpu_mut().mem_write(helper_pc, &helper_bytes).unwrap();

    // libalpha.so+0x100: 主入口函数
    let entry_pc = mod_alpha + 0x100;
    let main_asm = format!(
        "\
        stp x29, x30, [sp, #-16]!;\n\
        mov x29, sp;\n\
        // 1. BL helper(data_buf): stp(0) + mov(4) + movz(8) -> bl 在 +0xc, 目标 +0x200 => 偏移 0x1f4
        movz x0, #0x4200, lsl #16;\n\
        bl #0x1f4;\n\
        // 2. HLE memcpy(copy_buf, data_buf, 24)\n\
        mov x0, #0x{copy_buf:x};\n\
        mov x1, #0x{data_buf:x};\n\
        mov x2, #24;\n\
        mov x16, #0x{memcpy_pc:x};\n\
        blr x16;\n\
        // 3. 写入 UTF-16LE 'HELLO' 到 utf16_buf\n\
        mov x3, #0x{utf16_buf:x};\n\
        mov x4, #0x004c004c00450048;\n\
        str x4, [x3];\n\
        mov w5, #0x004f;\n\
        strh w5, [x3, #8];\n\
        // 4. BLR libbeta.so+0x200 (带 SHA-1 常量)\n\
        mov x0, #0x1122;\n\
        mov x16, #0x{beta_fn_pc:x};\n\
        blr x16;\n\
        // 5. JNIEnv->NewStringUTF (offset 0x538) 双次解引用调用\n\
        mov x0, #0x{jni_env_ptr:x};\n\
        mov x1, #0x{data_buf:x};\n\
        ldr x8, [x0];\n\
        ldr x8, [x8, #0x538];\n\
        blr x8;\n\
        ldp x29, x30, [sp], #16;\n\
        ret;\n"
    );
    let main_bytes = assemble(&main_asm, entry_pc).unwrap();
    emu.cpu_mut().mem_write(entry_pc, &main_bytes).unwrap();

    // 仅追踪 libalpha.so 与 libbeta.so 代码段（跳过 jni_stub_pc，使其模拟真实未追踪 ART 运行时）
    let mut tracer = BinaryTracer::new_dual_mmap(&idx_path, &ext_path, 4096, 8192, TraceLevel::Full)
        .unwrap();
    tracer.filter_mut().allow_range(mod_alpha, mod_alpha + 0x4000);
    tracer.filter_mut().allow_range(mod_beta, mod_beta + 0x4000);
    tracer.set_record_entry_regs(true);
    let modules = vec![
        TraceModuleInfo {
            name: "libalpha.so".to_string(),
            base: mod_alpha,
            size: 0x4000,
        },
        TraceModuleInfo {
            name: "libbeta.so".to_string(),
            base: mod_beta,
            size: 0x4000,
        },
    ];
    tracer.set_modules(modules.clone());
    emu.set_tracer(tracer).unwrap();
    // set_tracer 调用了 attach_tracer（linker 无 ELF 模块会覆盖为空），显式再注入测试双模块表
    emu.tracer_mut().set_modules(modules.clone());

    let ret = emu.call_address(entry_pc, &[0xAA, 0xBB]).unwrap();
    assert_eq!(ret, 0x1234);
    emu.tracer_mut().set_modules(modules.clone());
    emu.detach_tracer().unwrap();

    // 打包 .rtrace（自动吸收同级 .modules 伴生表）
    let info = TraceArchive::pack(
        &idx_path,
        Some(&ext_path),
        &rtrace_path,
        &TraceArchivePackOptions {
            base_addr: mod_alpha,
            note: Some("v051-rich-test".to_string()),
            compression_level: 6,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(info.modules.len(), 2);
    assert!(info.format_summary().contains("libalpha.so@0x40000000"));
    assert!(info.format_summary().contains("libbeta.so@0x41000000"));

    (dir, idx_path, ext_path, rtrace_path)
}

#[test]
fn test_module_map_opcode_strings_and_funcs_e2e() {
    // 1. 模块表编解码与 JNI 1.6 虚表名称校验
    let mods = vec![
        TraceModuleInfo {
            name: "/data/app/x/lib/arm64/libalpha.so".to_string(),
            base: 0x4000_0000,
            size: 0x4000,
        },
        TraceModuleInfo {
            name: "libbeta.so".to_string(),
            base: 0x4100_0000,
            size: 0x4000,
        },
    ];
    let encoded = encode_modules_meta(&mods);
    let decoded = decode_modules_meta(&encoded);
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].name, "libalpha.so");
    assert_eq!(jni_method_name_by_offset(0x538), Some("NewStringUTF"));
    assert_eq!(jni_method_name_by_offset(215 * 8), Some("RegisterNatives"));
    assert_eq!(jni_method_name_by_offset(0x539), None);

    // 2. 指令原始机器码格式化校验
    let with_op = decode_instruction_with_options(0x4000_0100, 0xD65F_03C0, None, true);
    assert!(with_op.contains("0x0000000040000100 [d65f03c0]: ret"), "{with_op}");
    let without_op = decode_instruction_with_options(0x4000_0100, 0xD65F_03C0, None, false);
    assert!(!without_op.contains("[d65f03c0]"), "{without_op}");

    // 3. 录制完整双模块 Trace 并验证 .idx + .modules 与 .rtrace 透明加载
    let (dir, idx_path, ext_path, rtrace_path) = record_rich_analysis_trace("core");
    let reader = TraceReader::open(&rtrace_path, None).unwrap();
    assert_eq!(reader.modules().len(), 2);
    assert_eq!(
        reader.format_addr_tag(0x4000_0300, 0).as_deref(),
        Some("libalpha.so+0x300")
    );
    assert_eq!(
        reader.format_addr_tag(0x4100_0200, 0).as_deref(),
        Some("libbeta.so+0x200")
    );

    // .idx 路径也能自动从同级 .modules 加载多模块表
    let idx_reader = TraceReader::open(&idx_path, Some(&ext_path)).unwrap();
    assert_eq!(idx_reader.modules().len(), 2);
    assert_eq!(
        idx_reader.format_addr_tag(0x4100_0204, 0).as_deref(),
        Some("libbeta.so+0x204")
    );

    // unpack 也能还原 .modules
    let unpack_dir = dir.join("unp");
    let unp = TraceArchive::unpack(&rtrace_path, &unpack_dir, Some("out"), false).unwrap();
    let unp_reader = TraceReader::open(&unp.idx_path, unp.ext_path.as_deref()).unwrap();
    assert_eq!(unp_reader.modules().len(), 2);

    // 4. 离线字符串扫描验证：必须同时捕获覆写前的瞬态串 TEMP_KEY、最终串 https://api.runidbg.dev、以及 UTF-16LE HELLO
    let strings = reader.scan_strings(&StringScanOptions {
        min_len: 4,
        include_utf16: true,
        sort_by: StringSortBy::FirstSeq,
        limit: 100,
        ..Default::default()
    });
    let values: Vec<&str> = strings.iter().map(|s| s.value.as_str()).collect();
    assert!(
        values.iter().any(|v| v.contains("TEMP_KEY")),
        "应抢救出被覆写前的瞬态字符串 TEMP_KEY，实际: {values:?}"
    );
    assert!(
        values.iter().any(|v| v.contains("https://api.runidbg.dev")),
        "应检出 https://api.runidbg.dev，实际: {values:?}"
    );
    assert!(
        !values.iter().any(|v| v.contains("hEMP_KEY")),
        "整条写指令前抢救不应产生半截拼缝噪声，实际: {values:?}"
    );
    assert!(
        strings
            .iter()
            .any(|s| s.encoding == "utf16le" && s.value == "HELLO"),
        "应检出 UTF-16LE 字符串 HELLO，实际: {strings:?}"
    );

    // filter 过滤验证
    let filtered = reader.scan_strings(&StringScanOptions {
        filter: Some("RUNIDBG".to_string()),
        ..Default::default()
    });
    assert!(!filtered.is_empty());
    assert!(filtered.iter().all(|s| s.value.to_ascii_lowercase().contains("runidbg")));

    // 5. 离线函数识别验证：BL(0x4000_0300)、BLR(0x4100_0200 + prologue + SHA-1)、JNIEnv::NewStringUTF、HLE::memcpy
    let (report, resolver) = reader
        .identify_functions(&FuncIdentifyOptions {
            sort_by: FuncSortBy::FirstSeq,
            ..Default::default()
        })
        .unwrap();
    let summary = report.format_summary(&resolver);
    assert!(
        report
            .functions
            .iter()
            .any(|f| f.entry_pc == 0x4000_0300 && f.source == "bl" && f.has_prologue),
        "应识别 BL 函数 libalpha.so+0x300:\n{summary}"
    );
    let beta_fn = report
        .functions
        .iter()
        .find(|f| f.entry_pc == 0x4100_0200)
        .unwrap_or_else(|| panic!("应识别 BLR 函数 libbeta.so+0x200:\n{summary}"));
    assert_eq!(beta_fn.source, "blr");
    assert_eq!(beta_fn.module_name.as_deref(), Some("libbeta.so"));
    assert_eq!(beta_fn.module_offset, Some(0x200));
    assert!(beta_fn.has_prologue);
    assert!(
        beta_fn
            .crypto_tags
            .iter()
            .any(|t| t.contains("MD5") || t.contains("SHA-1")),
        "应自动联动 MD5/SHA-1 密码学标签:\n{summary}"
    );
    assert!(
        report
            .external_calls
            .iter()
            .any(|e| e.kind == "jni" && e.name == "JNIEnv::NewStringUTF"),
        "应自动识别 JNIEnv::NewStringUTF:\n{summary}"
    );
    assert!(
        report
            .external_calls
            .iter()
            .any(|e| e.kind == "hle" && e.name == "HLE::memcpy"),
        "应自动识别 HLE::memcpy:\n{summary}"
    );
    // SymbolResolver 能正确格式化跨模块位置
    assert_eq!(resolver.format_rel_bracket(0x4100_0200), " [libbeta.so+0x200]");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "js")]
#[test]
fn test_js_trace_modules_strings_and_funcs() {
    use runidbg_arm64_emu_tracer::script::JsSession;

    let (dir, _, _, rtrace_path) = record_rich_analysis_trace("js");
    let sess = JsSession::new(&[], &dir, true).unwrap();
    let escaped_path = rtrace_path
        .to_str()
        .unwrap()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let code = format!(
        r#"(() => {{
            const tr = Trace.open("{escaped_path}");
            const mods = tr.modules();
            const loc = tr.resolveAddr("0x41000200");
            const strs = tr.scanStrings({{ minLen: 4, utf16: true }});
            const fnRep = tr.identifyFunctions({{ sort: "seq" }});
            tr.close();
            if (mods.length !== 2) throw new Error("bad modCount=" + mods.length);
            if (!loc || loc.label !== "libbeta.so+0x200") throw new Error("bad label");
            if (!strs.some(s => s.value.includes("https://api.runidbg.dev"))) throw new Error("missing url");
            if (!strs.some(s => s.encoding === "utf16le" && s.value === "HELLO")) throw new Error("missing utf16");
            if (!fnRep.functions.some(f => f.module === "libbeta.so" && f.offsetHex === "0x200")) throw new Error("missing beta fn");
            if (!fnRep.externalCalls.some(e => e.name === "JNIEnv::NewStringUTF")) throw new Error("missing jni");
            return "OK";
        }})()"#
    );
    let out = sess.eval_json_string(&code).unwrap();
    assert_eq!(out, "\"OK\"");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "mcp")]
#[test]
fn test_mcp_trace_strings_funcs_and_show_opcode() {
    use runidbg_arm64_emu_tracer::script::mcp::McpServer;
    use serde_json::json;

    let (dir, _, _, rtrace_path) = record_rich_analysis_trace("mcp");
    let mut mcp = McpServer::new(&dir, None).unwrap();

    // 1. trace_inspect dump 带 showOpcode + 自动多模块偏移
    let req1 = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "trace_inspect",
            "arguments": {
                "idxPath": rtrace_path.to_str().unwrap(),
                "action": "dump",
                "showOpcode": true,
                "limit": 10
            }
        }
    });
    let r1: serde_json::Value =
        serde_json::from_str(&mcp.handle_message(&req1.to_string()).unwrap()).unwrap();
    let b1: serde_json::Value =
        serde_json::from_str(r1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let lines1 = b1["lines"].as_array().unwrap();
    let first_line = lines1[0].as_str().unwrap();
    assert!(first_line.contains("[libalpha.so+0x100]"), "{first_line}");
    assert!(first_line.contains("[a9bf7bfd]"), "{first_line}");

    // 2. trace_strings
    let req2 = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "trace_strings",
            "arguments": {
                "idxPath": rtrace_path.to_str().unwrap(),
                "utf16": true
            }
        }
    });
    let r2: serde_json::Value =
        serde_json::from_str(&mcp.handle_message(&req2.to_string()).unwrap()).unwrap();
    let b2: serde_json::Value =
        serde_json::from_str(r2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(b2["summary"].as_str().unwrap().contains("https://api.runidbg.dev"));

    // 3. trace_funcs
    let req3 = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "trace_funcs",
            "arguments": {
                "idxPath": rtrace_path.to_str().unwrap()
            }
        }
    });
    let r3: serde_json::Value =
        serde_json::from_str(&mcp.handle_message(&req3.to_string()).unwrap()).unwrap();
    let b3: serde_json::Value =
        serde_json::from_str(r3["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let sum3 = b3["summary"].as_str().unwrap();
    assert!(sum3.contains("libbeta.so+0x200"), "{sum3}");
    assert!(sum3.contains("JNIEnv::NewStringUTF"), "{sum3}");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "ui")]
#[test]
fn test_web_ui_modules_opcode_strings_and_funcs_endpoints() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let (dir, _, _, rtrace_path) = record_rich_analysis_trace("ui");
    let handle = runidbg_arm64_emu_tracer::ui::start_trace_ui_server(
        &rtrace_path,
        None,
        0,
        "127.0.0.1:0",
    )
    .unwrap();
    let addr = handle.local_addr();
    let http_get = |path: &str| -> serde_json::Value {
        let mut s = TcpStream::connect(addr).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        let body = raw.split_once("\r\n\r\n").unwrap().1;
        serde_json::from_str(body).unwrap()
    };

    let info = http_get("/api/info");
    assert_eq!(info["modules"].as_array().unwrap().len(), 2);

    let dump = http_get("/api/trace/dump?skip=0&limit=5");
    let first = &dump["items"].as_array().unwrap()[0];
    assert_eq!(first["offset"], "libalpha.so+0x100");
    assert_eq!(first["opcodeHex"], "a9bf7bfd");

    let strs = http_get("/api/trace/strings?minLen=4&utf16=1");
    assert!(strs["strings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["value"].as_str().unwrap().contains("https://api.runidbg.dev")));

    let fns = http_get("/api/trace/funcs");
    assert!(fns["functions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["location"] == "libbeta.so+0x200"));
    assert!(fns["externalCalls"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["name"] == "JNIEnv::NewStringUTF"));

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_hle_memcpy_memmove_memset_emits_mem_write_with_caller_pc() {
    use runidbg_arm64_emu_tracer::tracer::{ExtKind, EXT_MEM_FLAG_FROM_HLE};
    use unicorn_engine::unicorn_const::Prot;

    let mut emu = AndroidEmulator::builder().build().unwrap();

    let code_base = 0x4000_0000u64;
    let rodata_src = 0x4210_0000u64;
    let dst_buf = 0x4210_1000u64;
    let fill_buf = 0x4210_2000u64;
    emu.cpu_mut().mem_map(code_base, 0x4000, Prot::ALL).unwrap();
    emu.cpu_mut().mem_map(rodata_src, 0x4000, Prot::ALL).unwrap();

    // 源串直接写入 .rodata（在 Trace 启动前写入，模拟从未被 Guest 指令读过的常量表/宿主内存）
    let secret = b"RODATA_HLE_SECRET_TOKEN_2026\0";
    emu.cpu_mut().mem_write(rodata_src, secret).unwrap();

    let memcpy_va = emu
        .register_hle_builtin("memcpy", HleBuiltin::Memcpy)
        .unwrap();
    let memmove_va = emu
        .register_hle_builtin("memmove", HleBuiltin::Memmove)
        .unwrap();
    let memset_va = emu
        .register_hle_builtin("memset", HleBuiltin::Memset)
        .unwrap();

    let entry_pc = code_base + 0x100;
    let asm = format!(
        r#"
        stp x29, x30, [sp, #-16]!
        mov x29, sp

        // 1) memcpy(dst_buf, rodata_src, 29)
        mov x0, #0x{dst_buf:x}
        mov x1, #0x{rodata_src:x}
        mov x2, #29
        mov x9, #0x{memcpy_va:x}
        blr x9

        // 2) memmove(dst_buf + 4, dst_buf, 10)  (重叠移动)
        mov x0, #0x{mv_dst:x}
        mov x1, #0x{dst_buf:x}
        mov x2, #10
        mov x9, #0x{memmove_va:x}
        blr x9

        // 3) memset(fill_buf, 'Z', 13)
        mov x0, #0x{fill_buf:x}
        mov x1, #0x5A
        mov x2, #13
        mov x9, #0x{memset_va:x}
        blr x9

        ldp x29, x30, [sp], #16
        ret
        "#,
        mv_dst = dst_buf + 4,
    );
    let code = assemble(&asm, entry_pc).unwrap();
    emu.cpu_mut().mem_write(entry_pc, &code).unwrap();

    let dir = make_temp_dir("hle_memwrite");
    let idx_path = dir.join("hle.idx");
    let ext_path = dir.join("hle.ext");
    let mut tracer =
        BinaryTracer::new_dual_mmap(&idx_path, &ext_path, 4096, 8192, TraceLevel::Full).unwrap();
    let modules = vec![TraceModuleInfo {
        name: "libhle.so".to_string(),
        base: code_base,
        size: 0x4000,
    }];
    tracer
        .filter_mut()
        .allow_range(code_base, code_base + 0x4000);
    emu.set_tracer(tracer).unwrap();
    emu.tracer_mut().set_modules(modules.clone());
    emu.call_address(entry_pc, &[]).unwrap();
    emu.tracer_mut().set_modules(modules);
    emu.detach_tracer().unwrap();

    let reader = TraceReader::open(&idx_path, Some(&ext_path)).unwrap();

    // 1. 检查 .ext 中确有带 caller_pc（位于 code_base..code_base+0x4000）的合成 MemWrite 记录
    let hle_writes: Vec<_> = (0..reader.ext_len())
        .filter_map(|i| reader.get_ext(i))
        .filter(|e| e.kind == ExtKind::MemWrite as u8 && e._pad[0] == EXT_MEM_FLAG_FROM_HLE)
        .collect();
    assert!(
        !hle_writes.is_empty(),
        "HLE memcpy/memmove/memset 必须产出合成 MemWrite 记录"
    );
    for w in &hle_writes {
        let wpc = w.pc;
        assert!(
            wpc >= code_base && wpc < code_base + 0x4000,
            "合成 MemWrite 必须携带调用点 caller_pc，实际: 0x{wpc:x}"
        );
    }

    // 2. 离线字符串扫描无需读过 rodata_src 即可直接识别出 memcpy 拷入的串！
    let strs = reader.scan_strings(&StringScanOptions {
        min_len: 4,
        ..Default::default()
    });
    assert!(
        strs.iter().any(|s| s.value.contains("RODATA_HLE_SECRET_TOKEN_2026")),
        "离线 strings 应直接检出 HLE memcpy 拷入的常量串，实际: {strs:?}"
    );

    // 3. 离线内存重建：dst_buf 应反映 memmove 重叠移动后的精确字节，fill_buf 应为 13 个 'Z'
    let mut expected_dst = secret.to_vec();
    expected_dst.copy_within(0..10, 4);
    let rec_dst: Vec<u8> = reader
        .reconstruct_mem_at(dst_buf, secret.len(), u32::MAX)
        .into_iter()
        .map(|b| b.expect("reconstructed byte should be known"))
        .collect();
    assert_eq!(rec_dst, expected_dst);

    let rec_fill: Vec<u8> = reader
        .reconstruct_mem_at(fill_buf, 13, u32::MAX)
        .into_iter()
        .map(|b| b.expect("reconstructed memset byte should be known"))
        .collect();
    assert_eq!(rec_fill, vec![b'Z'; 13]);

    // 4. --no-hle (include_hle = false) 应同时过滤 HLE 合成 MemWrite
    let no_hle_hits = reader.query_addr_history_filtered(
        fill_buf,
        13,
        None,
        Some(u32::MAX),
        false,
        true,
        false,
        100,
    );
    assert!(
        no_hle_hits.is_empty(),
        "include_hle=false 时不应返回 HLE 合成的 MemWrite: {no_hle_hits:?}"
    );
    let with_hle_hits = reader.query_addr_history_filtered(
        fill_buf,
        13,
        None,
        Some(u32::MAX),
        false,
        true,
        true,
        100,
    );
    assert!(!with_hle_hits.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_desktop_trace_pause_resume_switch_resets_delta_baseline() {
    use unicorn_engine::unicorn_const::Prot;

    let dir = make_temp_dir("desktop_pause_resume");
    let idx_path = dir.join("switch.idx");
    let ext_path = dir.join("switch.ext");

    // main:
    //   +0x00: stp x29, x30, [sp, #-16]!  (paused)
    //   +0x04: mov x0, #1                 (paused)
    //   +0x08: mov x1, #2                 (paused)
    //   +0x0c: bl  target_fn              (+0x20, paused)
    //   +0x10: mov x2, #99                (paused again after return)
    //   +0x14: ldp x29, x30, [sp], #16    (paused)
    //   +0x18: ret                        (paused)
    //   +0x1c: nop
    // target_fn (+0x20):
    //   +0x20: add x0, x0, x1             (recorded!)
    //   +0x24: add x0, x0, #40            (recorded!)
    //   +0x28: ret                        (recorded!)
    let mut emu = AndroidEmulator::builder().build().unwrap();
    let code_base = 0x4100_0000u64;
    let code = assemble(
        r#"
        stp x29, x30, [sp, #-16]!
        mov x0, #1
        mov x1, #2
        bl target_fn
        mov x2, #99
        ldp x29, x30, [sp], #16
        ret
        nop
    target_fn:
        add x0, x0, x1
        add x0, x0, #40
        ret
        "#,
        code_base,
    )
    .unwrap();
    emu.cpu_mut().mem_map(code_base, 0x4000, Prot::ALL).unwrap();
    emu.cpu_mut().mem_write(code_base, &code).unwrap();

    let tracer =
        BinaryTracer::new_dual_mmap(&idx_path, &ext_path, 4096, 8192, TraceLevel::Full).unwrap();
    // 在挂载 Tracer 之前注册开关 Hook（Unicorn 按注册顺序 FIFO 执行同地址 Hook），
    // 确保 target_entry 首条指令即被录制且返回点立即停录！
    let sw = tracer.switch_handle();
    let target_entry = code_base + 0x20;
    let target_ret = code_base + 0x28;
    let sw_on = sw.clone();
    emu.try_uc_mut()
        .unwrap()
        .add_code_hook(target_entry, target_entry, move |_uc, _addr, _size| {
            sw_on.resume();
        })
        .unwrap();
    let sw_off = sw.clone();
    emu.try_uc_mut()
        .unwrap()
        .add_code_hook(code_base + 0x10, code_base + 0x10, move |_uc, _addr, _size| {
            sw_off.pause();
        })
        .unwrap();

    // 以暂停态挂载 Tracer
    emu.set_tracer_with_active(tracer, false).unwrap();
    assert!(!emu.is_tracing_active());

    let ret = emu.call_address(code_base, &[]).unwrap();
    assert_eq!(ret, 43);
    assert!(!emu.is_tracing_active());
    emu.detach_tracer().unwrap();

    let reader = TraceReader::open(&idx_path, Some(&ext_path)).unwrap();
    let pcs: Vec<u64> = (0..reader.len())
        .map(|i| reader.get(i).unwrap().pc)
        .collect();
    assert!(
        pcs.contains(&target_entry) && pcs.contains(&target_ret),
        "target_fn 区间指令必须被录制，实际 pcs={pcs:#x?}"
    );
    assert!(
        !pcs.contains(&code_base) && !pcs.contains(&(code_base + 0x10)),
        "暂停区间指令不得被录制，实际 pcs={pcs:#x?}"
    );
    // 恢复后的第一条录制指令不应携带暂停期间对 X0/X1 的陈旧 delta
    let first_rec = reader.get(0).unwrap();
    let first_mask = first_rec.reg_diff_mask;
    assert_eq!(
        first_mask, 0,
        "恢复录制后的首条指令必须重置寄存器基线（diff_mask 应为 0），实际: 0x{first_mask:x}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "js")]
#[test]
fn test_js_trace_pause_resume_reentrant_inside_hook_attach() {
    use runidbg_arm64_emu_tracer::script::JsSession;

    let dir = make_temp_dir("js_trace_pause_resume");
    let idx_path = dir.join("js_switch.idx");
    let idx_str = idx_path.to_string_lossy().replace('\\', "/");

    let script = format!(
        r#"
        const emu = Emu.create();
        const mod = emu.load("samples/libcrypto_sign.so");
        const base = mod.symbol("JNI_OnLoad");
        if (!base) throw new Error("JNI_OnLoad not found");
        emu.mem.patchAsm(base, `
            stp x29, x30, [sp, #-16]!
            mov x0, #10
            mov x1, #20
            bl target_fn
            mov x2, #77
            ldp x29, x30, [sp], #16
            ret
            nop
        target_fn:
            add x0, x0, x1
            add x0, x0, #5
            ret
        `);

        let enterSeen = false;
        let leaveSeen = false;
        emu.hook.attach(base + 0x20, {{
            onEnter() {{
                enterSeen = true;
                emu.trace.resume();
                if (!emu.trace.isActive()) throw new Error("expected active after resume");
            }},
            onLeave() {{
                leaveSeen = true;
                emu.trace.pause();
                if (emu.trace.isActive()) throw new Error("expected paused after pause");
            }},
        }});

        emu.trace.start({{ output: "{idx_str}", level: "full", paused: true }});
        if (emu.trace.isActive() !== false) throw new Error("expected paused at start");

        const ret = emu.call(base);
        if (ret !== 35) throw new Error("unexpected ret: " + ret);
        if (!enterSeen || !leaveSeen) throw new Error("hooks did not fire");

        const stats = emu.trace.stop();
        if (stats.records < 3 || stats.records > 5) {{
            throw new Error("unexpected recorded insns: " + JSON.stringify(stats));
        }}
        if (emu.trace.isActive() !== false) throw new Error("expected inactive after stop");
        "#
    );

    let session = JsSession::new(&[], &dir, true).unwrap();
    session
        .eval_source(&script)
        .expect("JS trace pause/resume script should succeed");

    let reader = TraceReader::open(&idx_path, None).unwrap();
    let pcs: Vec<u64> = (0..reader.len())
        .map(|i| reader.get(i).unwrap().pc)
        .collect();
    assert!(pcs.len() >= 3 && pcs.len() <= 5, "pcs={pcs:#x?}");
    // 第一条录制指令必须是 target_fn (+0x20)，而非 main (+0x00)，且基线已重置
    let base = pcs[0] - 0x20;
    assert!(pcs.contains(&(base + 0x20)), "pcs={pcs:#x?}");
    assert!(pcs.contains(&(base + 0x28)), "pcs={pcs:#x?}");
    assert!(!pcs.contains(&base), "pcs={pcs:#x?}");
    assert!(!pcs.contains(&(base + 0x14)), "pcs={pcs:#x?}");
    let first_mask = reader.get(0).unwrap().reg_diff_mask;
    assert_eq!(first_mask, 0, "first_mask=0x{first_mask:x}");

    let _ = fs::remove_dir_all(&dir);
}
