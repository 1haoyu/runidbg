use runidbg_arm64_emu_tracer::jni::JObjectRef;
use runidbg_arm64_emu_tracer::loader::DexValue;
use runidbg_arm64_emu_tracer::AndroidEmulator;
use unicorn_engine::unicorn_const::Prot;

fn write_uleb128(buf: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// 构造一个最小合法 DEX 035 字节流，包含：
/// - `com/example/Base` (extends `java/lang/Object`)
/// - `com/example/Config` (extends `com/example/Base`)
///   - `static final String API_KEY = "RUNIDBG-DEX-KEY"`
///   - `static final int MAGIC = 2026`
///   - `static final char[] PIN = {'A', 'B', 'C'}`
fn build_minimal_dex() -> Vec<u8> {
    // 严格按字典序排列的字符串表
    let strings = [
        "API_KEY",              // 0
        "I",                    // 1
        "Lcom/example/Base;",   // 2
        "Lcom/example/Config;", // 3
        "Ljava/lang/Object;",   // 4
        "Ljava/lang/String;",   // 5
        "MAGIC",                // 6
        "PIN",                  // 7
        "RUNIDBG-DEX-KEY",      // 8
        "[C",                   // 9
    ];
    // type_ids: index -> string_idx
    // 0: I (1)
    // 1: Lcom/example/Base; (2)
    // 2: Lcom/example/Config; (3)
    // 3: Ljava/lang/Object; (4)
    // 4: Ljava/lang/String; (5)
    // 5: [C (9)
    let type_str_idxs: [u32; 6] = [1, 2, 3, 4, 5, 9];

    // field_ids: (class_type_idx, type_idx, name_str_idx)
    // 0: Config.API_KEY : Ljava/lang/String;
    // 1: Config.MAGIC   : I
    // 2: Config.PIN     : [C
    let fields: [(u16, u16, u32); 3] = [
        (2, 4, 0),
        (2, 0, 6),
        (2, 5, 7),
    ];

    let header_size = 112usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let field_ids_off = type_ids_off + type_str_idxs.len() * 4;
    let class_defs_off = field_ids_off + fields.len() * 8;
    let data_start = class_defs_off + 2 * 32;

    let mut buf = vec![0u8; data_start];

    // 写入 string_data_item 并回填 string_ids
    for (i, s) in strings.iter().enumerate() {
        let off = buf.len() as u32;
        buf[string_ids_off + i * 4..string_ids_off + i * 4 + 4]
            .copy_from_slice(&off.to_le_bytes());
        write_uleb128(&mut buf, s.encode_utf16().count() as u32);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }

    // 写入 type_ids
    for (i, &sidx) in type_str_idxs.iter().enumerate() {
        buf[type_ids_off + i * 4..type_ids_off + i * 4 + 4].copy_from_slice(&sidx.to_le_bytes());
    }

    // 写入 field_ids
    for (i, &(cidx, tidx, nidx)) in fields.iter().enumerate() {
        let base = field_ids_off + i * 8;
        buf[base..base + 2].copy_from_slice(&cidx.to_le_bytes());
        buf[base + 2..base + 4].copy_from_slice(&tidx.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&nidx.to_le_bytes());
    }

    // Config 的 class_data_item（3 个 static fields，0 instance/direct/virtual）
    let config_class_data_off = buf.len() as u32;
    write_uleb128(&mut buf, 3); // static_fields_size
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0);
    // field 0 (diff=0), field 1 (diff=1), field 2 (diff=1)
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0x0019); // public static final
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 0x0019);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 0x0019);

    // Config 的 static_values_off (encoded_array_item: 3 个值)
    let config_static_values_off = buf.len() as u32;
    write_uleb128(&mut buf, 3);
    // [0] VALUE_STRING(0x17), arg=0 (1 byte idx = 8 -> "RUNIDBG-DEX-KEY")
    buf.push(0x17);
    buf.push(8);
    // [1] VALUE_INT(0x04), arg=1 (2 bytes LE = 2026 = 0x07EA)
    buf.push((1 << 5) | 0x04);
    buf.extend_from_slice(&2026u16.to_le_bytes());
    // [2] VALUE_ARRAY(0x1C): 3 个 VALUE_CHAR(0x03) = 'A', 'B', 'C'
    buf.push(0x1C);
    write_uleb128(&mut buf, 3);
    for ch in *b"ABC" {
        buf.push(0x03); // VALUE_CHAR, arg=0 (1 byte)
        buf.push(ch);
    }

    // class_def 0: com/example/Base (super = Object)
    let c0 = class_defs_off;
    buf[c0..c0 + 4].copy_from_slice(&1u32.to_le_bytes()); // class_idx = Base
    buf[c0 + 4..c0 + 8].copy_from_slice(&0x0001u32.to_le_bytes()); // public
    buf[c0 + 8..c0 + 12].copy_from_slice(&3u32.to_le_bytes()); // superclass = Object
    buf[c0 + 16..c0 + 20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    // class_def 1: com/example/Config (super = Base, class_data + static_values)
    let c1 = class_defs_off + 32;
    buf[c1..c1 + 4].copy_from_slice(&2u32.to_le_bytes()); // class_idx = Config
    buf[c1 + 4..c1 + 8].copy_from_slice(&0x0001u32.to_le_bytes());
    buf[c1 + 8..c1 + 12].copy_from_slice(&1u32.to_le_bytes()); // superclass = Base
    buf[c1 + 16..c1 + 20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    buf[c1 + 24..c1 + 28].copy_from_slice(&config_class_data_off.to_le_bytes());
    buf[c1 + 28..c1 + 32].copy_from_slice(&config_static_values_off.to_le_bytes());

    // 填充 DEX header (112 bytes)
    buf[0..8].copy_from_slice(b"dex\n035\0");
    let file_size = buf.len() as u32;
    buf[32..36].copy_from_slice(&file_size.to_le_bytes());
    buf[36..40].copy_from_slice(&112u32.to_le_bytes());
    buf[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    buf[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    buf[60..64].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
    buf[64..68].copy_from_slice(&(type_str_idxs.len() as u32).to_le_bytes());
    buf[68..72].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
    buf[80..84].copy_from_slice(&(fields.len() as u32).to_le_bytes());
    buf[84..88].copy_from_slice(&(field_ids_off as u32).to_le_bytes());
    buf[96..100].copy_from_slice(&2u32.to_le_bytes());
    buf[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());

    buf
}

#[test]
fn dex_metadata_static_values_superclass_and_strict_find_class() {
    let dex = build_minimal_dex();
    let mut emu = AndroidEmulator::builder()
        .package_name("com.example.demo")
        .build()
        .expect("build emu");

    let count = emu.load_dex_bytes("classes.dex", &dex).expect("load dex");
    assert_eq!(count, 2);
    assert!(emu.jni().dex_index.has_class("com/example/Config"));
    assert_eq!(
        emu.jni().dex_index.get_static_value("com/example/Config", "MAGIC"),
        Some(&DexValue::Int(2026))
    );
    assert!(emu
        .vfs()
        .get_overlay_file("/data/app/com.example.demo/classes.dex")
        .is_some());

    // 通过真实 JNIEnv vtable 测试 GetStaticObjectField / GetStaticIntField / GetSuperclass / IsAssignableFrom / strict FindClass
    let env_ptr = emu.jni().jni_env_ptr();
    let mut vtable_bytes = [0u8; 8];
    emu.uc().mem_read(env_ptr, &mut vtable_bytes).unwrap();
    let vtable = u64::from_le_bytes(vtable_bytes);
    let read_slot = |emu: &AndroidEmulator, slot: u64| -> u64 {
        let mut b = [0u8; 8];
        emu.uc().mem_read(vtable + slot * 8, &mut b).unwrap();
        u64::from_le_bytes(b)
    };
    let fn_find_class = read_slot(&emu, 6);
    let fn_get_superclass = read_slot(&emu, 10);
    let fn_is_assignable = read_slot(&emu, 11);
    let fn_exc_check = read_slot(&emu, 228);
    let fn_exc_clear = read_slot(&emu, 17);
    let fn_get_static_fid = read_slot(&emu, 144);
    let fn_get_static_obj = read_slot(&emu, 145);
    let fn_get_static_int = read_slot(&emu, 150);

    let scratch = 0x4700_0000u64;
    emu.uc_mut()
        .mem_map(scratch, 0x2000, Prot::READ | Prot::WRITE)
        .unwrap();
    let mut write_s = |off: u64, s: &str| -> u64 {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        emu.uc_mut().mem_write(scratch + off, &bytes).unwrap();
        scratch + off
    };
    let p_cfg = write_s(0, "com/example/Config");
    let p_base = write_s(32, "com/example/Base");
    let p_fake = write_s(64, "com/fake/AntiEmu");
    let p_sys = write_s(96, "java/lang/String");
    let p_api_key = write_s(128, "API_KEY");
    let p_sig_str = write_s(144, "Ljava/lang/String;");
    let p_magic = write_s(176, "MAGIC");
    let p_sig_int = write_s(192, "I");
    let p_pin = write_s(208, "PIN");
    let p_sig_carr = write_s(224, "[C");

    let cls_cfg = emu.call_address(fn_find_class, &[env_ptr, p_cfg]).unwrap();
    let cls_base = emu.call_address(fn_find_class, &[env_ptr, p_base]).unwrap();
    assert_ne!(cls_cfg, 0);
    assert_ne!(cls_base, 0);

    // 1. 静态 String / int / [C 字段自动从 DEX static_values 回填
    let fid_key = emu
        .call_address(fn_get_static_fid, &[env_ptr, cls_cfg, p_api_key, p_sig_str])
        .unwrap();
    let key_ref = emu
        .call_address(fn_get_static_obj, &[env_ptr, cls_cfg, fid_key])
        .unwrap();
    assert_eq!(
        emu.jni().objects.get_string(JObjectRef(key_ref)),
        Some("RUNIDBG-DEX-KEY")
    );

    let fid_magic = emu
        .call_address(fn_get_static_fid, &[env_ptr, cls_cfg, p_magic, p_sig_int])
        .unwrap();
    assert_eq!(
        emu.call_address(fn_get_static_int, &[env_ptr, cls_cfg, fid_magic])
            .unwrap(),
        2026
    );

    let fid_pin = emu
        .call_address(fn_get_static_fid, &[env_ptr, cls_cfg, p_pin, p_sig_carr])
        .unwrap();
    let pin_ref = emu
        .call_address(fn_get_static_obj, &[env_ptr, cls_cfg, fid_pin])
        .unwrap();
    assert_eq!(
        emu.jni().objects.get_chars(JObjectRef(pin_ref)),
        Some([b'A' as u16, b'B' as u16, b'C' as u16].as_slice())
    );

    // 2. GetSuperclass & IsAssignableFrom
    let sup = emu
        .call_address(fn_get_superclass, &[env_ptr, cls_cfg])
        .unwrap();
    assert_eq!(sup, cls_base);
    assert_eq!(
        emu.call_address(fn_is_assignable, &[env_ptr, cls_cfg, cls_base])
            .unwrap(),
        1
    );
    assert_eq!(
        emu.call_address(fn_is_assignable, &[env_ptr, cls_base, cls_cfg])
            .unwrap(),
        0
    );

    // 3. FindClass 严格模式：假类返回 NULL + 抛 ClassNotFoundException，系统类与真实类放行
    emu.jni_mut().strict_find_class = true;
    assert_eq!(
        emu.call_address(fn_find_class, &[env_ptr, p_fake]).unwrap(),
        0
    );
    assert_eq!(emu.call_address(fn_exc_check, &[env_ptr]).unwrap(), 1);
    let _ = emu.call_address(fn_exc_clear, &[env_ptr]).unwrap();
    assert_ne!(
        emu.call_address(fn_find_class, &[env_ptr, p_sys]).unwrap(),
        0
    );
    assert_ne!(
        emu.call_address(fn_find_class, &[env_ptr, p_cfg]).unwrap(),
        0
    );
}

#[cfg(feature = "js")]
#[test]
fn js_dex_load_and_query() {
    use runidbg_arm64_emu_tracer::script::JsRunner;

    let dex = build_minimal_dex();
    let tmp = std::env::temp_dir().join("runidbg_test_classes.dex");
    std::fs::write(&tmp, &dex).unwrap();

    let script = format!(
        r#"
        const emu = Emu.create({{ packageName: "com.example.jsdex" }});
        const res = emu.loadDex({path:?});
        if (res.classes !== 2 || res.dexCount !== 1) {{
            throw new Error("unexpected loadDex result: " + JSON.stringify(res));
        }}
        const list = emu.dex.classes("com/example/");
        if (list.length !== 2 || list[0] !== "com/example/Base" || list[1] !== "com/example/Config") {{
            throw new Error("unexpected dex.classes: " + JSON.stringify(list));
        }}
        const info = emu.dex.classInfo("com/example/Config");
        if (!info || info.superClass !== "com/example/Base" || info.staticValues.API_KEY !== "RUNIDBG-DEX-KEY" || info.staticValues.MAGIC !== 2026) {{
            throw new Error("unexpected dex.classInfo: " + JSON.stringify(info));
        }}
        emu.jni.setStrictFindClass(true);
        "#,
        path = tmp.to_string_lossy()
    );

    JsRunner::run_source_with_args(&script, &[]).expect("JS DEX test failed");
    let _ = std::fs::remove_file(&tmp);
}

/// 构造无 `static_values_off`、仅通过 `<clinit>()V` 字节码初始化静态数组的 DEX 035（还原真实 D8/R8 产物）：
/// - `cas/r0.a : [C` via `const/16 + new-array + fill-array-data + sput-object` (`'0'..'f'`)
/// - `cas/r0.b : [B` via `const/4 + new-array + aput-byte + sput-object` (`[0x11, 0x22, 0x33]`)
/// - `cas/r0.c : [C` via `const-string "XYZ" + invoke-virtual String.toCharArray()[C + move-result-object + sput-object`
#[cfg(feature = "apk")]
fn build_clinit_array_dex() -> Vec<u8> {
    // strings:
    // 0: "<clinit>"
    // 1: "Lcas/r0;"
    // 2: "Ljava/lang/Object;"
    // 3: "Ljava/lang/String;"
    // 4: "V"
    // 5: "XYZ"
    // 6: "[B"
    // 7: "[C"
    // 8: "a"
    // 9: "b"
    // 10: "c"
    // 11: "toCharArray"
    let strings = [
        "<clinit>",
        "Lcas/r0;",
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        "V",
        "XYZ",
        "[B",
        "[C",
        "a",
        "b",
        "c",
        "toCharArray",
    ];
    // type_ids:
    // 0: Lcas/r0; (1)
    // 1: Ljava/lang/Object; (2)
    // 2: Ljava/lang/String; (3)
    // 3: V (4)
    // 4: [B (6)
    // 5: [C (7)
    let type_str_idxs: [u32; 6] = [1, 2, 3, 4, 6, 7];

    // proto_ids: (shorty_str_idx, ret_type_idx, params_off)
    // 0: ()V  -> ret=3 (V)
    // 1: ()[C -> ret=5 ([C)
    let protos: [(u32, u32, u32); 2] = [(4, 3, 0), (7, 5, 0)];

    // field_ids: (class_type_idx, type_idx, name_str_idx)
    // 0: cas/r0.a : [C
    // 1: cas/r0.b : [B
    // 2: cas/r0.c : [C
    let fields: [(u16, u16, u32); 3] = [(0, 5, 8), (0, 4, 9), (0, 5, 10)];

    // method_ids: (class_type_idx, proto_idx, name_str_idx)
    // 0: cas/r0.<clinit>()V
    // 1: Ljava/lang/String;.toCharArray()[C
    let methods: [(u16, u16, u32); 2] = [(0, 0, 0), (2, 1, 11)];

    let header_size = 112usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let proto_ids_off = type_ids_off + type_str_idxs.len() * 4;
    let field_ids_off = proto_ids_off + protos.len() * 12;
    let method_ids_off = field_ids_off + fields.len() * 8;
    let class_defs_off = method_ids_off + methods.len() * 8;
    let data_start = class_defs_off + 32;

    let mut buf = vec![0u8; data_start];

    for (i, s) in strings.iter().enumerate() {
        let off = buf.len() as u32;
        buf[string_ids_off + i * 4..string_ids_off + i * 4 + 4]
            .copy_from_slice(&off.to_le_bytes());
        write_uleb128(&mut buf, s.encode_utf16().count() as u32);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }
    for (i, &sidx) in type_str_idxs.iter().enumerate() {
        buf[type_ids_off + i * 4..type_ids_off + i * 4 + 4].copy_from_slice(&sidx.to_le_bytes());
    }
    for (i, &(shorty, ret, params)) in protos.iter().enumerate() {
        let base = proto_ids_off + i * 12;
        buf[base..base + 4].copy_from_slice(&shorty.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&ret.to_le_bytes());
        buf[base + 8..base + 12].copy_from_slice(&params.to_le_bytes());
    }
    for (i, &(cidx, tidx, nidx)) in fields.iter().enumerate() {
        let base = field_ids_off + i * 8;
        buf[base..base + 2].copy_from_slice(&cidx.to_le_bytes());
        buf[base + 2..base + 4].copy_from_slice(&tidx.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&nidx.to_le_bytes());
    }
    for (i, &(cidx, pidx, nidx)) in methods.iter().enumerate() {
        let base = method_ids_off + i * 8;
        buf[base..base + 2].copy_from_slice(&cidx.to_le_bytes());
        buf[base + 2..base + 4].copy_from_slice(&pidx.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&nidx.to_le_bytes());
    }

    // 4-byte align before code_item
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
    let clinit_code_off = buf.len() as u32;

    // 构造 <clinit>()V Dalvik 指令流（code units）:
    // 1) a = new char[16] + fill-array-data('0'..'f') + sput-object field@0
    // pc=0: const/16 v0, 16 (2 units)
    // pc=2: new-array v0, v0, type@5 ([C) (2 units)
    let mut insns: Vec<u16> = vec![0x0013, 16u16, 0x0023, 5u16];
    // pc=4: fill-array-data v0, +rel (3 units) -> 回填 rel
    let fill_pc = insns.len();
    insns.push(0x0026);
    insns.push(0);
    insns.push(0);
    // pc=7: sput-object v0, field@0 (2 units)
    insns.push(0x0069);
    insns.push(0u16);

    // 2) b = new byte[3]; b[0]=0x11; b[1]=0x22; b[2]=0x33; sput-object field@1
    // const/4 v0, 3
    insns.push((3u16 << 12) | 0x0012);
    // new-array v0, v0, type@4 ([B)
    insns.push(0x0023);
    insns.push(4u16);
    for (idx, val) in [(0u16, 0x11u16), (1u16, 0x22u16), (2u16, 0x33u16)] {
        // const/4 v1, idx
        insns.push((idx << 12) | (1u16 << 8) | 0x12);
        // const/16 v2, val
        insns.push((2u16 << 8) | 0x13);
        insns.push(val);
        // aput-byte v2, v0, v1 (op=0x4F, vAA=2, vBB=0, vCC=1)
        insns.push((2u16 << 8) | 0x4F);
        insns.push(1u16 << 8);
    }
    // sput-object v0, field@1
    insns.push(0x0069);
    insns.push(1u16);

    // 3) c = "XYZ".toCharArray(); sput-object field@2
    // const-string v0, string@5 ("XYZ")
    insns.push(0x001A);
    insns.push(5u16);
    // invoke-virtual {v0}, method@1 (String.toCharArray()[C) -> 35c: A=1, op=0x6E, method=1, C=0
    insns.push((1u16 << 12) | 0x006E);
    insns.push(1u16);
    insns.push(0u16);
    // move-result-object v0
    insns.push(0x000C);
    // sput-object v0, field@2
    insns.push(0x0069);
    insns.push(2u16);

    // return-void
    insns.push(0x000E);
    // 4-byte (2-unit) align payload
    if !insns.len().is_multiple_of(2) {
        insns.push(0x0000);
    }
    let payload_pc = insns.len();
    let rel = (payload_pc - fill_pc) as i32 as u32;
    insns[fill_pc + 1] = (rel & 0xFFFF) as u16;
    insns[fill_pc + 2] = (rel >> 16) as u16;

    // fill-array-data-payload: ident=0x0300, width=2, size=16, data='0'..'f'
    insns.push(0x0300);
    insns.push(2u16);
    insns.push(16u16);
    insns.push(0u16);
    for ch in b"0123456789abcdef" {
        insns.push(u16::from(*ch));
    }

    // code_item header (16 bytes)
    buf.extend_from_slice(&4u16.to_le_bytes()); // registers_size
    buf.extend_from_slice(&0u16.to_le_bytes()); // ins_size
    buf.extend_from_slice(&1u16.to_le_bytes()); // outs_size
    buf.extend_from_slice(&0u16.to_le_bytes()); // tries_size
    buf.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
    buf.extend_from_slice(&(insns.len() as u32).to_le_bytes());
    for u in insns {
        buf.extend_from_slice(&u.to_le_bytes());
    }

    // class_data_item: 3 static fields, 0 instance fields, 1 direct method (<clinit>), 0 virtual
    let class_data_off = buf.len() as u32;
    write_uleb128(&mut buf, 3);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 0);
    // static fields 0, 1, 2
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0x0019);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 0x0019);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 0x0019);
    // direct method 0 (<clinit>)
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0x10008); // ACC_STATIC | ACC_CONSTRUCTOR
    write_uleb128(&mut buf, clinit_code_off);

    // class_def 0: Lcas/r0; (static_values_off = 0!)
    let c0 = class_defs_off;
    buf[c0..c0 + 4].copy_from_slice(&0u32.to_le_bytes());
    buf[c0 + 4..c0 + 8].copy_from_slice(&0x0001u32.to_le_bytes());
    buf[c0 + 8..c0 + 12].copy_from_slice(&1u32.to_le_bytes());
    buf[c0 + 16..c0 + 20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    buf[c0 + 24..c0 + 28].copy_from_slice(&class_data_off.to_le_bytes());
    buf[c0 + 28..c0 + 32].copy_from_slice(&0u32.to_le_bytes());

    // DEX header
    buf[0..8].copy_from_slice(b"dex\n035\0");
    let file_size = buf.len() as u32;
    buf[32..36].copy_from_slice(&file_size.to_le_bytes());
    buf[36..40].copy_from_slice(&112u32.to_le_bytes());
    buf[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    buf[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    buf[60..64].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
    buf[64..68].copy_from_slice(&(type_str_idxs.len() as u32).to_le_bytes());
    buf[68..72].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
    buf[72..76].copy_from_slice(&(protos.len() as u32).to_le_bytes());
    buf[76..80].copy_from_slice(&(proto_ids_off as u32).to_le_bytes());
    buf[80..84].copy_from_slice(&(fields.len() as u32).to_le_bytes());
    buf[84..88].copy_from_slice(&(field_ids_off as u32).to_le_bytes());
    buf[88..92].copy_from_slice(&(methods.len() as u32).to_le_bytes());
    buf[92..96].copy_from_slice(&(method_ids_off as u32).to_le_bytes());
    buf[96..100].copy_from_slice(&1u32.to_le_bytes());
    buf[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
    buf
}

#[cfg(feature = "apk")]
#[test]
fn dex_clinit_static_arrays_and_apk_direct_load() {
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let dex1 = build_minimal_dex();
    let dex9 = build_clinit_array_dex();

    let apk_path = std::env::temp_dir().join(format!(
        "runidbg_test_clinit_{}.apk",
        std::process::id()
    ));
    {
        let file = std::fs::File::create(&apk_path).unwrap();
        let mut zw = zip::ZipWriter::new(file);
        let opts = SimpleFileOptions::default();
        zw.start_file("classes.dex", opts).unwrap();
        zw.write_all(&dex1).unwrap();
        zw.start_file("classes9.dex", opts).unwrap();
        zw.write_all(&dex9).unwrap();
        zw.finish().unwrap();
    }

    let mut emu = AndroidEmulator::builder()
        .package_name("com.example.clinit")
        .build()
        .expect("build emu");
    let total = emu.load_dex(&apk_path).expect("load_dex(.apk) should extract classes*.dex");
    assert_eq!(total, 3);
    assert_eq!(emu.jni().dex_index.dex_count(), 2);

    // 验证 <clinit> 提取的 3 个静态数组（a: fill-array-data [C, b: aput-byte [B, c: String.toCharArray() [C）
    let expected_hex: Vec<DexValue> = b"0123456789abcdef"
        .iter()
        .map(|&ch| DexValue::Char(u16::from(ch)))
        .collect();
    assert_eq!(
        emu.jni().dex_index.get_static_value("cas/r0", "a"),
        Some(&DexValue::Array(expected_hex))
    );
    assert_eq!(
        emu.jni().dex_index.get_static_value("cas/r0", "b"),
        Some(&DexValue::Array(vec![
            DexValue::Byte(0x11),
            DexValue::Byte(0x22),
            DexValue::Byte(0x33),
        ]))
    );
    assert_eq!(
        emu.jni().dex_index.get_static_value("cas/r0", "c"),
        Some(&DexValue::Array(vec![
            DexValue::Char(u16::from(b'X')),
            DexValue::Char(u16::from(b'Y')),
            DexValue::Char(u16::from(b'Z')),
        ]))
    );

    // 验证通过 JNIEnv::GetStaticObjectField 直接取回 [C char[]
    let env_ptr = emu.jni().jni_env_ptr();
    let mut vb = [0u8; 8];
    emu.uc().mem_read(env_ptr, &mut vb).unwrap();
    let vtable = u64::from_le_bytes(vb);
    let read_slot = |emu: &AndroidEmulator, slot: u64| -> u64 {
        let mut b = [0u8; 8];
        emu.uc().mem_read(vtable + slot * 8, &mut b).unwrap();
        u64::from_le_bytes(b)
    };
    let fn_find_class = read_slot(&emu, 6);
    let fn_get_static_fid = read_slot(&emu, 144);
    let fn_get_static_obj = read_slot(&emu, 145);

    let scratch = 0x4710_0000u64;
    emu.uc_mut()
        .mem_map(scratch, 0x1000, Prot::READ | Prot::WRITE)
        .unwrap();
    let mut ws = |off: u64, s: &str| -> u64 {
        let mut bs = s.as_bytes().to_vec();
        bs.push(0);
        emu.uc_mut().mem_write(scratch + off, &bs).unwrap();
        scratch + off
    };
    let p_cls = ws(0, "cas/r0");
    let p_a = ws(32, "a");
    let p_sig = ws(48, "[C");
    let cls_ref = emu.call_address(fn_find_class, &[env_ptr, p_cls]).unwrap();
    let fid_a = emu
        .call_address(fn_get_static_fid, &[env_ptr, cls_ref, p_a, p_sig])
        .unwrap();
    let arr_ref = emu
        .call_address(fn_get_static_obj, &[env_ptr, cls_ref, fid_a])
        .unwrap();
    let got_chars = emu
        .jni()
        .objects
        .get_chars(JObjectRef(arr_ref))
        .expect("cas/r0.a should materialize as [C");
    let got_str = String::from_utf16_lossy(got_chars);
    assert_eq!(got_str, "0123456789abcdef");

    // JS 端 emu.loadDex(apkPath) 与 StringBuilder 在注册 onUnhandled 时的内置优先级端到端验证
    #[cfg(feature = "js")]
    {
        use runidbg_arm64_emu_tracer::script::JsRunner;

        let script = format!(
            r#"
            const emu = Emu.create({{ packageName: "com.example.apkdex" }});
            const res = emu.loadDex({apk:?});
            if (res.classes !== 3 || res.dexCount !== 2) {{
                throw new Error("unexpected apk loadDex: " + JSON.stringify(res));
            }}
            const info = emu.dex.classInfo("cas/r0");
            if (!info || !Array.isArray(info.staticValues.a) || info.staticValues.a.length !== 16) {{
                throw new Error("missing clinit char[] a: " + JSON.stringify(info));
            }}
            const hex = String.fromCharCode(...info.staticValues.a);
            if (hex !== "0123456789abcdef") {{
                throw new Error("unexpected hex table: " + hex);
            }}

            // 注册 onUnhandled 哨兵：StringBuilder / StringBuffer 的 NewObject/AllocObject/<init>/append/toString 等绝不能落入 onUnhandled
            const unhandled = [];
            emu.jni.onUnhandled((ev) => {{
                unhandled.push(ev.kind + ":" + ev.className + "." + ev.name + ev.sig);
                return "fallback_sentinel";
            }});

            const envPtr = emu.jni.envPtr;
            const vtable = Number(emu.mem.readU64(envPtr));
            const slot = (idx) => Number(emu.mem.readU64(vtable + idx * 8));
            const fnFindClass = slot(6);
            const fnAllocObj = slot(27);
            const fnNewObj = slot(28);
            const fnGetMid = slot(33);
            const fnCallObj = slot(34);
            const fnCallChar = slot(43);
            const fnCallInt = slot(49);
            const fnCallVoid = slot(61);

            const scratch = emu.mem.alloc(2048);
            let off = 0;
            const ws = (s) => {{
                const addr = scratch + off;
                emu.mem.writeCString(addr, s);
                off += s.length + 8;
                return addr;
            }};

            const clsSb = emu.call(fnFindClass, envPtr, ws("java/lang/StringBuilder"));
            const midInit0 = emu.call(fnGetMid, envPtr, clsSb, ws("<init>"), ws("()V"));
            const midInitS = emu.call(fnGetMid, envPtr, clsSb, ws("<init>"), ws("(Ljava/lang/String;)V"));
            const midAppS = emu.call(fnGetMid, envPtr, clsSb, ws("append"), ws("(Ljava/lang/String;)Ljava/lang/StringBuilder;"));
            const midAppI = emu.call(fnGetMid, envPtr, clsSb, ws("append"), ws("(I)Ljava/lang/StringBuilder;"));
            const midInsert = emu.call(fnGetMid, envPtr, clsSb, ws("insert"), ws("(ILjava/lang/String;)Ljava/lang/StringBuilder;"));
            const midDelete = emu.call(fnGetMid, envPtr, clsSb, ws("delete"), ws("(II)Ljava/lang/StringBuilder;"));
            const midRev = emu.call(fnGetMid, envPtr, clsSb, ws("reverse"), ws("()Ljava/lang/StringBuilder;"));
            const midLen = emu.call(fnGetMid, envPtr, clsSb, ws("length"), ws("()I"));
            const midCharAt = emu.call(fnGetMid, envPtr, clsSb, ws("charAt"), ws("(I)C"));
            const midIndexOf = emu.call(fnGetMid, envPtr, clsSb, ws("indexOf"), ws("(Ljava/lang/String;)I"));
            const midToStr = emu.call(fnGetMid, envPtr, clsSb, ws("toString"), ws("()Ljava/lang/String;"));

            // 路径 1: NewObject + append + insert + delete + toString（挂着 onUnhandled）
            const sb1 = emu.call(fnNewObj, envPtr, clsSb, midInit0);
            emu.call(fnCallObj, envPtr, sb1, midAppS, emu.jni.newString("hello"));
            emu.call(fnCallObj, envPtr, sb1, midAppI, 2026);
            emu.call(fnCallObj, envPtr, sb1, midInsert, 5, emu.jni.newString("-"));
            const s1 = emu.jni.getString(emu.call(fnCallObj, envPtr, sb1, midToStr));
            if (s1 !== "hello-2026") throw new Error("sb1 mismatch: " + s1);
            if (emu.call(fnCallInt, envPtr, sb1, midLen) !== 10) throw new Error("sb1 len mismatch");
            if (emu.call(fnCallChar, envPtr, sb1, midCharAt, 5) !== 45) throw new Error("sb1 charAt mismatch");
            if (emu.call(fnCallInt, envPtr, sb1, midIndexOf, emu.jni.newString("2026")) !== 6) {{
                throw new Error("sb1 indexOf mismatch");
            }}

            // 路径 2: AllocObject + CallVoidMethod("<init>(String)") + delete + reverse
            const sb2 = emu.call(fnAllocObj, envPtr, clsSb);
            emu.call(fnCallVoid, envPtr, sb2, midInitS, emu.jni.newString("abXXcd"));
            emu.call(fnCallObj, envPtr, sb2, midDelete, 2, 4);
            emu.call(fnCallObj, envPtr, sb2, midRev);
            const s2 = emu.jni.getString(emu.call(fnCallObj, envPtr, sb2, midToStr));
            if (s2 !== "dcba") throw new Error("sb2 mismatch: " + s2);

            if (unhandled.length !== 0) {{
                throw new Error("StringBuilder unexpectedly hit onUnhandled: " + JSON.stringify(unhandled));
            }}

            // 路径 3: 模拟真实 C++ RAII ScopedLocalRef（每次 append 后立刻 DeleteLocalRef(ret)）+ UTF-16 代理对 + StringBuffer 类身份
            const fnNewLocalRef = slot(25);
            const fnDelLocalRef = slot(23);
            const fnGetObjClass = slot(31);
            const fnIsInstanceOf = slot(32);
            const fnGetStaticFid = slot(144);
            const fnGetStaticObj = slot(145);
            const fnGetStaticInt = slot(150);
            const midAppC = emu.call(fnGetMid, envPtr, clsSb, ws("append"), ws("(C)Ljava/lang/StringBuilder;"));

            const sb3 = emu.call(fnNewObj, envPtr, clsSb, midInit0);
            const sample = "0123456789abcdef";
            for (let i = 0; i < sample.length; i++) {{
                const retRef = emu.call(fnCallObj, envPtr, sb3, midAppC, sample.charCodeAt(i));
                emu.call(fnDelLocalRef, envPtr, retRef);
            }}
            // NewLocalRef + DeleteLocalRef 也不应提前销毁 sb3
            const dupRef = emu.call(fnNewLocalRef, envPtr, sb3);
            emu.call(fnDelLocalRef, envPtr, dupRef);
            const s3 = emu.jni.getString(emu.call(fnCallObj, envPtr, sb3, midToStr));
            if (s3 !== sample) {{
                throw new Error("StringBuilder RAII DeleteLocalRef lost data: " + s3);
            }}

            // UTF-16 代理对拼接与 reverse 保留（😀 = U+1F600 = 0xD83D 0xDE00）
            const sbSur = emu.call(fnNewObj, envPtr, clsSb, midInit0);
            const r1 = emu.call(fnCallObj, envPtr, sbSur, midAppC, 0x41);   // 'A'
            emu.call(fnDelLocalRef, envPtr, r1);
            const r2 = emu.call(fnCallObj, envPtr, sbSur, midAppC, 0xD83D);
            emu.call(fnDelLocalRef, envPtr, r2);
            const r3 = emu.call(fnCallObj, envPtr, sbSur, midAppC, 0xDE00);
            emu.call(fnDelLocalRef, envPtr, r3);
            const r4 = emu.call(fnCallObj, envPtr, sbSur, midAppC, 0x42);   // 'B'
            emu.call(fnDelLocalRef, envPtr, r4);
            const rRev = emu.call(fnCallObj, envPtr, sbSur, midRev);
            emu.call(fnDelLocalRef, envPtr, rRev);
            const surStr = emu.jni.getString(emu.call(fnCallObj, envPtr, sbSur, midToStr));
            if (surStr !== "B😀A") {{
                throw new Error("StringBuilder surrogate reverse mismatch: " + surStr);
            }}

            // StringBuffer 必须保留 java/lang/StringBuffer 类身份
            const clsBuf = emu.call(fnFindClass, envPtr, ws("java/lang/StringBuffer"));
            const bufInit = emu.call(fnGetMid, envPtr, clsBuf, ws("<init>"), ws("()V"));
            const bufObj = emu.call(fnNewObj, envPtr, clsBuf, bufInit);
            if (emu.call(fnIsInstanceOf, envPtr, bufObj, clsBuf) !== 1) {{
                throw new Error("StringBuffer should be instance of StringBuffer");
            }}
            if (emu.call(fnIsInstanceOf, envPtr, bufObj, clsSb) !== 0) {{
                throw new Error("StringBuffer should not report StringBuilder class");
            }}
            const bufClsGot = emu.call(fnGetObjClass, envPtr, bufObj);
            if (bufClsGot !== clsBuf) {{
                throw new Error("GetObjectClass(StringBuffer) mismatch");
            }}

            // 路径 4: GetStaticObjectField / GetStaticIntField 优先级：DEX <clinit> 与 Build.* 必须优先于 onUnhandled
            const clsR0 = emu.call(fnFindClass, envPtr, ws("cas/r0"));
            const fidR0A = emu.call(fnGetStaticFid, envPtr, clsR0, ws("a"), ws("[C"));
            const r0ARef = emu.call(fnGetStaticObj, envPtr, clsR0, fidR0A);
            const r0AChars = emu.jni.getCharArray(r0ARef);
            if (r0AChars !== "0123456789abcdef") {{
                throw new Error("GetStaticObjectField cas/r0.a shadowed by onUnhandled: " + JSON.stringify(r0AChars));
            }}
            const clsBuild = emu.call(fnFindClass, envPtr, ws("android/os/Build"));
            const fidModel = emu.call(fnGetStaticFid, envPtr, clsBuild, ws("MODEL"), ws("Ljava/lang/String;"));
            const modelStr = emu.jni.getString(emu.call(fnGetStaticObj, envPtr, clsBuild, fidModel));
            if (!modelStr || modelStr.length === 0) {{
                throw new Error("Build.MODEL should resolve from builtin table");
            }}
            const clsVer = emu.call(fnFindClass, envPtr, ws("android/os/Build$VERSION"));
            const fidSdk = emu.call(fnGetStaticFid, envPtr, clsVer, ws("SDK_INT"), ws("I"));
            const sdkInt = emu.call(fnGetStaticInt, envPtr, clsVer, fidSdk);
            if (sdkInt < 21) {{
                throw new Error("Build$VERSION.SDK_INT mismatch: " + sdkInt);
            }}
            if (unhandled.length !== 0) {{
                throw new Error("DEX static_values / Build.* / StringBuilder hit onUnhandled: " + JSON.stringify(unhandled));
            }}
            // 未知静态字段仍应正常回落到 onUnhandled
            const clsMiss = emu.call(fnFindClass, envPtr, ws("com/test/Missing"));
            const fidMiss = emu.call(fnGetStaticFid, envPtr, clsMiss, ws("z"), ws("Ljava/lang/String;"));
            const missRef = emu.call(fnGetStaticObj, envPtr, clsMiss, fidMiss);
            if (missRef === 0 || unhandled.length !== 1) {{
                throw new Error("unknown static field should fall back to onUnhandled: " + JSON.stringify(unhandled));
            }}
            "#,
            apk = apk_path.to_string_lossy()
        );
        JsRunner::run_source_with_args(&script, &[]).expect("JS APK loadDex + StringBuilder test failed");
    }

    let _ = std::fs::remove_file(&apk_path);
}
