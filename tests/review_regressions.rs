use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use runidbg_arm64_emu_tracer::backend::{BackendKind, BackendWithData, CpuBackend};
use runidbg_arm64_emu_tracer::good64::assemble;
use runidbg_arm64_emu_tracer::jni::handler::{JniContext, JniHandler};
use runidbg_arm64_emu_tracer::jni::types::{FieldDesc, JObject, JObjectRef, JValue};
use runidbg_arm64_emu_tracer::loader::{DexIndex, DexValue, HleBuiltin};
use runidbg_arm64_emu_tracer::memory::MemoryManager;
use runidbg_arm64_emu_tracer::os::device::DeviceProfile;
use runidbg_arm64_emu_tracer::os::vfs::{ENOENT, ENOTDIR};
use runidbg_arm64_emu_tracer::timetravel::{RecordConfig, TimeTravelPlayer};
use runidbg_arm64_emu_tracer::tracer::{BinaryTracer, TraceLevel, TraceReader};
use runidbg_arm64_emu_tracer::AndroidEmulator;
use unicorn_engine::unicorn_const::Prot;

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "runidbg_review_{tag}_{}_{seq}.{ext}",
        std::process::id()
    ))
}

fn get_hle(emu: &mut AndroidEmulator, sym: &str) -> u64 {
    let builtin = HleBuiltin::from_symbol(sym).expect("known HLE symbol");
    let mut mem = std::mem::replace(
        &mut emu.uc_mut().get_data_mut().mem,
        MemoryManager::new(0, 0),
    );
    let mut tramp = std::mem::take(&mut emu.uc_mut().get_data_mut().trampolines);
    let addr = tramp
        .register(emu.uc_mut(), &mut mem, sym, builtin)
        .expect("register HLE");
    emu.uc_mut().get_data_mut().mem = mem;
    emu.uc_mut().get_data_mut().trampolines = tramp;
    addr
}

fn jni_slot(emu: &AndroidEmulator, slot: usize) -> u64 {
    let env_ptr = emu.jni().jni_env_ptr();
    let table_ptr = u64::from_le_bytes(
        emu.uc()
            .mem_read_as_vec(env_ptr, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    u64::from_le_bytes(
        emu.uc()
            .mem_read_as_vec(table_ptr + (slot as u64) * 8, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    )
}

fn read_cstr(emu: &AndroidEmulator, addr: u64) -> String {
    let bytes = emu.uc().mem_read_as_vec(addr, 128).unwrap();
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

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

/// 构造最小合法 AArch64 ET_DYN ELF64（支持可选 `DT_SONAME` 与多个 `DT_NEEDED`）
fn build_minimal_aarch64_so(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x1000];
    let strtab_off = 0x100usize;
    let mut str_pos = strtab_off + 1;
    let soname_off = soname.map(|s| {
        let off = (str_pos - strtab_off) as u64;
        buf[str_pos..str_pos + s.len()].copy_from_slice(s.as_bytes());
        str_pos += s.len() + 1;
        off
    });
    let mut needed_offs = Vec::new();
    for dep in needed {
        let off = (str_pos - strtab_off) as u64;
        needed_offs.push(off);
        buf[str_pos..str_pos + dep.len()].copy_from_slice(dep.as_bytes());
        str_pos += dep.len() + 1;
    }
    let strtab_sz = (str_pos - strtab_off) as u64;

    let dyn_off = 0x200usize;
    let mut dyn_entries: Vec<(u64, u64)> = vec![
        (5, strtab_off as u64), // DT_STRTAB
        (10, strtab_sz),        // DT_STRSZ
        (6, 0x300),             // DT_SYMTAB
        (11, 24),               // DT_SYMENT
    ];
    if let Some(soff) = soname_off {
        dyn_entries.push((14, soff)); // DT_SONAME
    }
    for noff in needed_offs {
        dyn_entries.push((1, noff)); // DT_NEEDED
    }
    dyn_entries.push((0, 0)); // DT_NULL
    for (i, &(tag, val)) in dyn_entries.iter().enumerate() {
        let off = dyn_off + i * 16;
        buf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }
    let dyn_sz = (dyn_entries.len() * 16) as u64;

    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    // Phdr 0: PT_LOAD
    let p0 = 0x40;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
    buf[p0 + 32..p0 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[p0 + 40..p0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[p0 + 48..p0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    // Phdr 1: PT_DYNAMIC
    let p1 = 0x40 + 56;
    buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
    buf[p1 + 4..p1 + 8].copy_from_slice(&6u32.to_le_bytes());
    buf[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 24..p1 + 32].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&dyn_sz.to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&dyn_sz.to_le_bytes());
    buf[p1 + 48..p1 + 56].copy_from_slice(&8u64.to_le_bytes());

    buf
}

/// 1. 回归：`.rtape` v2 必须完整保留 `cnt == 1` 与 `cnt > 1` 的所有 `local_refs` 以及每帧引用账本 `local_frames`
#[test]
fn test_tape_v2_preserves_single_and_multi_local_refs_and_frames() {
    let tape_path = temp_path("tape_v2_lrefs", "rtape");
    let _ = std::fs::remove_file(&tape_path);

    let (s1, s2, s3, s4) = {
        let mut emu = AndroidEmulator::builder().build().unwrap();
        let (s1, s2, s3, s4) = {
            let objs = &mut emu.uc_mut().get_data_mut().jni.objects;
            let s1 = objs.add_local(JObject::String("one_ref".to_string()));
            let s2 = objs.add_local(JObject::String("two_refs".to_string()));
            let _ = objs.retain_local(s2);
            objs.push_local_frame();
            let s3 = objs.add_local(JObject::String("keep_in_frame".to_string()));
            let s4 = objs.add_local(JObject::String("drop_in_frame".to_string()));
            (s1, s2, s3, s4)
        };
        emu.save_tape(&tape_path, "lrefs_v2").unwrap();
        (s1, s2, s3, s4)
    };

    let (mut restored, _) = AndroidEmulator::from_tape(&tape_path, BackendKind::Unicorn).unwrap();
    let env_ptr = restored.jni().jni_env_ptr();
    let fn_ref_type = jni_slot(&restored, 232); // GetObjectRefType
    let fn_del_local = jni_slot(&restored, 23); // DeleteLocalRef
    let fn_pop_frame = jni_slot(&restored, 20); // PopLocalFrame

    // Critical #1 回归：cnt == 1 的局部引用 s1 恢复后必须仍是有效 LocalRef (1)
    assert_eq!(
        restored.call_address(fn_ref_type, &[env_ptr, s1.0]).unwrap(),
        1,
        "cnt==1 local_ref s1 must survive .rtape v2 roundtrip"
    );
    // cnt == 2 的 s2 需 DeleteLocalRef 两次才真正释放
    assert_eq!(
        restored.call_address(fn_ref_type, &[env_ptr, s2.0]).unwrap(),
        1
    );
    restored.call_address(fn_del_local, &[env_ptr, s2.0]).unwrap();
    assert_eq!(
        restored.call_address(fn_ref_type, &[env_ptr, s2.0]).unwrap(),
        1,
        "s2 had refcount 2 and must stay alive after first DeleteLocalRef"
    );
    restored.call_address(fn_del_local, &[env_ptr, s2.0]).unwrap();
    assert_eq!(
        restored.call_address(fn_ref_type, &[env_ptr, s2.0]).unwrap(),
        0,
        "s2 must be freed after second DeleteLocalRef"
    );

    // PopLocalFrame(s3): s3 应晋升到外层帧保持存活，同帧 s4 应被回收
    let kept = restored
        .call_address(fn_pop_frame, &[env_ptr, s3.0])
        .unwrap();
    assert_eq!(kept, s3.0);
    assert_eq!(
        restored.call_address(fn_ref_type, &[env_ptr, s3.0]).unwrap(),
        1
    );
    assert_eq!(
        restored.call_address(fn_ref_type, &[env_ptr, s4.0]).unwrap(),
        0
    );

    let _ = std::fs::remove_file(&tape_path);
}

/// 2. 回归：逐帧引用账本（`PushLocalFrame`/`PopLocalFrame`）对跨帧 `StringBuilder.append`、`cnt > 1` 的 `keep`、GlobalRef `keep` 与 `List`/`Map` 容器保护
#[test]
fn test_local_frame_refcount_ledger_stringbuilder_and_containers() {
    let mut emu = AndroidEmulator::builder().build().unwrap();
    let scratch = 0x4800_0000u64;
    emu.uc_mut()
        .mem_map(scratch, 0x4000, Prot::READ | Prot::WRITE)
        .unwrap();
    let env_ptr = emu.jni().jni_env_ptr();
    let fn_push_frame = jni_slot(&emu, 19);
    let fn_pop_frame = jni_slot(&emu, 20);
    let fn_del_local = jni_slot(&emu, 23);
    let fn_ref_type = jni_slot(&emu, 232);
    let fn_find_class = jni_slot(&emu, 6);
    let fn_get_mid = jni_slot(&emu, 33);
    let fn_new_obj = jni_slot(&emu, 28); // NewObject
    let fn_call_obj = jni_slot(&emu, 34); // CallObjectMethod
    let fn_new_str = jni_slot(&emu, 167); // NewStringUTF

    let write_s = |emu: &mut AndroidEmulator, off: u64, s: &str| -> u64 {
        let p = scratch + off;
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        emu.uc_mut().mem_write(p, &b).unwrap();
        p
    };

    let p_sb = write_s(&mut emu, 0x00, "java/lang/StringBuilder");
    let p_init = write_s(&mut emu, 0x40, "<init>");
    let p_init_sig = write_s(&mut emu, 0x60, "()V");
    let p_append = write_s(&mut emu, 0x80, "append");
    let p_append_sig = write_s(
        &mut emu,
        0xA0,
        "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
    );
    let p_tostring = write_s(&mut emu, 0x100, "toString");
    let p_tostring_sig = write_s(&mut emu, 0x120, "()Ljava/lang/String;");
    let p_hello = write_s(&mut emu, 0x140, "hello_frame");

    let cls_sb = emu.call_address(fn_find_class, &[env_ptr, p_sb]).unwrap();
    let mid_init = emu
        .call_address(fn_get_mid, &[env_ptr, cls_sb, p_init, p_init_sig])
        .unwrap();
    let mid_append = emu
        .call_address(fn_get_mid, &[env_ptr, cls_sb, p_append, p_append_sig])
        .unwrap();
    let mid_tostring = emu
        .call_address(fn_get_mid, &[env_ptr, cls_sb, p_tostring, p_tostring_sig])
        .unwrap();

    // A) 外层帧创建 StringBuilder sb；内层帧调用 sb.append("hello_frame") 返回 retained sb；PopLocalFrame(0) 后 sb 仍存活且内容完整
    let sb = emu
        .call_address(fn_new_obj, &[env_ptr, cls_sb, mid_init])
        .unwrap();
    assert_eq!(emu.call_address(fn_push_frame, &[env_ptr, 16]).unwrap(), 0);
    let arg_str = emu.call_address(fn_new_str, &[env_ptr, p_hello]).unwrap();
    let sb_ret = emu
        .call_address(fn_call_obj, &[env_ptr, sb, mid_append, arg_str])
        .unwrap();
    assert_eq!(sb_ret, sb);
    assert_eq!(emu.call_address(fn_pop_frame, &[env_ptr, 0]).unwrap(), 0);

    // sb 必须仍活着（仅扣除了内层帧那 1 个引用，外层帧的 1 个仍在）
    assert_eq!(emu.call_address(fn_ref_type, &[env_ptr, sb]).unwrap(), 1);
    let str_out = emu
        .call_address(fn_call_obj, &[env_ptr, sb, mid_tostring])
        .unwrap();
    let text = match emu
        .uc()
        .get_data()
        .jni
        .objects
        .get(JObjectRef(str_out))
    {
        Some(JObject::String(s)) => s.clone(),
        other => panic!("expected String, got {other:?}"),
    };
    assert_eq!(text, "hello_frame");

    // B) 帧内对象 keep 在帧内被 retain 2 次；PopLocalFrame(keep) 后在外层帧仅保留 1 次引用
    let k = {
        let objs = &mut emu.uc_mut().get_data_mut().jni.objects;
        objs.push_local_frame();
        let k = objs.add_local(JObject::String("kept".to_string()));
        let _ = objs.retain_local(k);
        let _freed = objs.pop_local_frame(k);
        k
    };
    assert_eq!(emu.call_address(fn_ref_type, &[env_ptr, k.0]).unwrap(), 1);
    emu.call_address(fn_del_local, &[env_ptr, k.0]).unwrap();
    assert_eq!(
        emu.call_address(fn_ref_type, &[env_ptr, k.0]).unwrap(),
        0,
        "keep promoted out of PopLocalFrame must have net refcount 1 in outer frame"
    );

    // C) GlobalRef 作为 PopLocalFrame 的 keep 参数：不破坏 GlobalRef，且仍可访问
    let g = {
        let objs = &mut emu.uc_mut().get_data_mut().jni.objects;
        let tmp = objs.add_local(JObject::String("global_keep".to_string()));
        let g = objs.new_global(tmp);
        objs.delete_local(tmp);
        objs.push_local_frame();
        let _freed = objs.pop_local_frame(g);
        g
    };
    assert_eq!(emu.call_address(fn_ref_type, &[env_ptr, g.0]).unwrap(), 2); // JNIGlobalRefType

    // D) 外层 List / Map 容器引用的帧内子对象在 PopLocalFrame 后不得被悬空销毁；
    //    当外层容器自身随后被 DeleteLocalRef 时，无外部引用的子对象必须级联回收（无内存泄漏）
    let (outer_list, outer_map, inner_list_elem, inner_map_val) = {
        let objs = &mut emu.uc_mut().get_data_mut().jni.objects;
        let outer_list = objs.add_local(JObject::List {
            class_name: "java/util/ArrayList".to_string(),
            items: Vec::new(),
        });
        let outer_map = objs.add_local(JObject::Map {
            class_name: "java/util/HashMap".to_string(),
            entries: Vec::new(),
        });
        objs.push_local_frame();
        let e1 = objs.add_local(JObject::String("in_list".to_string()));
        let k2 = objs.add_local(JObject::String("k".to_string()));
        let e2 = objs.add_local(JObject::String("in_map".to_string()));
        if let Some(JObject::List { items, .. }) = objs.get_mut(outer_list) {
            items.push(e1);
        }
        if let Some(JObject::Map { entries, .. }) = objs.get_mut(outer_map) {
            entries.push((k2, e2));
        }
        objs.pop_local_frame(JObjectRef::NULL);
        (outer_list, outer_map, e1, e2)
    };
    assert!(emu.uc().get_data().jni.objects.get(inner_list_elem).is_some());
    assert!(emu.uc().get_data().jni.objects.get(inner_map_val).is_some());
    // 删除外层容器后，曾经仅由容器持有的内层子对象必须级联释放
    emu.call_address(fn_del_local, &[env_ptr, outer_list.0])
        .unwrap();
    emu.call_address(fn_del_local, &[env_ptr, outer_map.0])
        .unwrap();
    assert!(emu.uc().get_data().jni.objects.get(inner_list_elem).is_none());
    assert!(emu.uc().get_data().jni.objects.get(inner_map_val).is_none());
}

/// 3. 回归：`StringBuilder` 边界校验 / unpaired surrogate / 负数参数不截断，`ExceptionOccurred` 与 `GetObjectField` 独立引用计数
#[test]
fn test_stringbuilder_bounds_surrogates_exception_and_field_refcount() {
    let mut emu = AndroidEmulator::builder().build().unwrap();
    let scratch = 0x4810_0000u64;
    emu.uc_mut()
        .mem_map(scratch, 0x4000, Prot::READ | Prot::WRITE)
        .unwrap();
    let env_ptr = emu.jni().jni_env_ptr();
    let fn_find_class = jni_slot(&emu, 6);
    let fn_throw_new = jni_slot(&emu, 14);
    let fn_exc_occ = jni_slot(&emu, 15);
    let fn_exc_clr = jni_slot(&emu, 17);
    let fn_del_local = jni_slot(&emu, 23);
    let fn_new_obj = jni_slot(&emu, 28);
    let fn_get_mid = jni_slot(&emu, 33);
    let fn_call_obj = jni_slot(&emu, 34);
    let fn_call_char = jni_slot(&emu, 43);
    let fn_call_void = jni_slot(&emu, 61);
    let fn_get_fid = jni_slot(&emu, 94);
    let fn_get_obj_field = jni_slot(&emu, 95);
    let fn_new_char_arr = jni_slot(&emu, 177);

    let write_s = |emu: &mut AndroidEmulator, off: u64, s: &str| -> u64 {
        let p = scratch + off;
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        emu.uc_mut().mem_write(p, &b).unwrap();
        p
    };

    let p_sb = write_s(&mut emu, 0x00, "java/lang/StringBuilder");
    let p_init = write_s(&mut emu, 0x40, "<init>");
    let p_init_sig = write_s(&mut emu, 0x60, "()V");
    let p_acp = write_s(&mut emu, 0x80, "appendCodePoint");
    let p_acp_sig = write_s(&mut emu, 0xA0, "(I)Ljava/lang/StringBuilder;");
    let p_charat = write_s(&mut emu, 0xE0, "charAt");
    let p_charat_sig = write_s(&mut emu, 0x100, "(I)C");
    let p_getchars = write_s(&mut emu, 0x120, "getChars");
    let p_getchars_sig = write_s(&mut emu, 0x140, "(II[CI)V");
    let p_delete = write_s(&mut emu, 0x160, "delete");
    let p_delete_sig = write_s(&mut emu, 0x180, "(II)Ljava/lang/StringBuilder;");
    let p_setlen = write_s(&mut emu, 0x1C0, "setLength");
    let p_setlen_sig = write_s(&mut emu, 0x1E0, "(I)V");
    let p_exc_cls = write_s(&mut emu, 0x200, "java/lang/RuntimeException");
    let p_exc_msg = write_s(&mut emu, 0x240, "boom");

    let cls_sb = emu.call_address(fn_find_class, &[env_ptr, p_sb]).unwrap();
    let mid_init = emu
        .call_address(fn_get_mid, &[env_ptr, cls_sb, p_init, p_init_sig])
        .unwrap();
    let mid_acp = emu
        .call_address(fn_get_mid, &[env_ptr, cls_sb, p_acp, p_acp_sig])
        .unwrap();
    let mid_charat = emu
        .call_address(fn_get_mid, &[env_ptr, cls_sb, p_charat, p_charat_sig])
        .unwrap();
    let mid_getchars = emu
        .call_address(fn_get_mid, &[env_ptr, cls_sb, p_getchars, p_getchars_sig])
        .unwrap();
    let mid_delete = emu
        .call_address(fn_get_mid, &[env_ptr, cls_sb, p_delete, p_delete_sig])
        .unwrap();
    let mid_setlen = emu
        .call_address(fn_get_mid, &[env_ptr, cls_sb, p_setlen, p_setlen_sig])
        .unwrap();

    let sb = emu
        .call_address(fn_new_obj, &[env_ptr, cls_sb, mid_init])
        .unwrap();
    // appendCodePoint(0xD83D) 应保留孤立 BMP surrogate，不丢弃
    let sb2 = emu
        .call_address(fn_call_obj, &[env_ptr, sb, mid_acp, 0xD83D])
        .unwrap();
    assert_eq!(sb2, sb);
    emu.call_address(fn_del_local, &[env_ptr, sb2]).unwrap();
    assert_eq!(
        emu.call_address(fn_call_char, &[env_ptr, sb, mid_charat, 0])
            .unwrap(),
        0xD83D
    );

    // getChars 越界 dst_begin > dst.len() 与负数 start 不得 panic
    let dst = emu.call_address(fn_new_char_arr, &[env_ptr, 4]).unwrap();
    emu.call_address(fn_call_void, &[env_ptr, sb, mid_getchars, 0, 1, dst, 100])
        .unwrap();
    emu.call_address(
        fn_call_void,
        &[env_ptr, sb, mid_getchars, (-1i32) as u32 as u64, 1, dst, 0],
    )
    .unwrap();

    // delete(-5, 1) 与 setLength(-1) 应忽略，不可钳位为 0 把首字符删掉
    let sb3 = emu
        .call_address(
            fn_call_obj,
            &[env_ptr, sb, mid_delete, (-5i32) as u32 as u64, 1],
        )
        .unwrap();
    emu.call_address(fn_del_local, &[env_ptr, sb3]).unwrap();
    emu.call_address(
        fn_call_void,
        &[env_ptr, sb, mid_setlen, (-1i32) as u32 as u64],
    )
    .unwrap();
    assert_eq!(
        emu.call_address(fn_call_char, &[env_ptr, sb, mid_charat, 0])
            .unwrap(),
        0xD83D
    );

    // ThrowNew + ExceptionOccurred + DeleteLocalRef(exc) 后异常本体仍由 pending_exception 钉住
    let cls_exc = emu
        .call_address(fn_find_class, &[env_ptr, p_exc_cls])
        .unwrap();
    assert_eq!(
        emu.call_address(fn_throw_new, &[env_ptr, cls_exc, p_exc_msg])
            .unwrap(),
        0
    );
    let e1 = emu.call_address(fn_exc_occ, &[env_ptr]).unwrap();
    assert_ne!(e1, 0);
    emu.call_address(fn_del_local, &[env_ptr, e1]).unwrap();
    let e2 = emu.call_address(fn_exc_occ, &[env_ptr]).unwrap();
    assert_eq!(e2, e1);
    assert!(emu.uc().get_data().jni.objects.get(JObjectRef(e2)).is_some());
    emu.call_address(fn_del_local, &[env_ptr, e2]).unwrap();
    emu.call_address(fn_exc_clr, &[env_ptr]).unwrap();
    assert_eq!(emu.call_address(fn_exc_occ, &[env_ptr]).unwrap(), 0);

    // GetObjectField 从 Custom.fields 取出的对象被 DeleteLocalRef 后字段对象不得悬空
    let (holder, field_val) = {
        let objs = &mut emu.uc_mut().get_data_mut().jni.objects;
        let fv = objs.add_local(JObject::String("field_payload".to_string()));
        let mut fields = HashMap::new();
        fields.insert("token".to_string(), JValue::Object(fv));
        let h = objs.add_local(JObject::Custom {
            class_name: "com/test/Holder".to_string(),
            fields,
        });
        (h, fv)
    };
    let p_hcls = write_s(&mut emu, 0x280, "com/test/Holder");
    let p_fname = write_s(&mut emu, 0x2C0, "token");
    let p_fsig = write_s(&mut emu, 0x2E0, "Ljava/lang/String;");
    let cls_h = emu
        .call_address(fn_find_class, &[env_ptr, p_hcls])
        .unwrap();
    let fid = emu
        .call_address(fn_get_fid, &[env_ptr, cls_h, p_fname, p_fsig])
        .unwrap();
    let got1 = emu
        .call_address(fn_get_obj_field, &[env_ptr, holder.0, fid])
        .unwrap();
    assert_eq!(got1, field_val.0);
    emu.call_address(fn_del_local, &[env_ptr, got1]).unwrap();
    let got2 = emu
        .call_address(fn_get_obj_field, &[env_ptr, holder.0, fid])
        .unwrap();
    assert_eq!(got2, field_val.0);
    assert!(emu.uc().get_data().jni.objects.get(field_val).is_some());
}

/// 4. 回归：时间旅行录制/离线回放中显式 `GetStaticIntField` Hook 返回 `0` 不得在回放时错误回落到 `Build$VERSION.SDK_INT`
#[test]
fn test_timetravel_get_static_field_hook_zero_and_fallback_parity() {
    struct ZeroSdkHook;
    impl JniHandler for ZeroSdkHook {
        fn get_static_int_field(
            &mut self,
            _ctx: &mut JniContext<'_>,
            class_name: &str,
            field: &FieldDesc,
        ) -> i32 {
            if class_name == "android/os/Build$VERSION" && field.name == "SDK_INT" {
                runidbg_arm64_emu_tracer::jni::env::set_last_jni_hook_id(Some(77));
                return 0;
            }
            0
        }
    }

    let tape_path = temp_path("tt_static_zero", "rtape");
    let _ = std::fs::remove_file(&tape_path);

    let code_addr = 0x5240_0000u64;
    let out_addr = 0x5240_2000u64;
    let expected_unhooked_sdk: u64 = 34;

    {
        let mut emu = AndroidEmulator::builder()
            .jni_handler(Box::new(ZeroSdkHook))
            .build()
            .unwrap();
        {
            let mut mem = std::mem::replace(
                &mut emu.cpu_mut().get_data_mut().mem,
                MemoryManager::new(0, 0),
            );
            mem.map_labeled(
                emu.cpu_mut(),
                code_addr,
                0x1000,
                Prot::READ | Prot::EXEC,
                "[tt_sf:code]",
                0,
            )
            .unwrap();
            mem.map_labeled(
                emu.cpu_mut(),
                out_addr,
                0x1000,
                Prot::READ | Prot::WRITE,
                "[tt_sf:data]",
                0,
            )
            .unwrap();
            emu.cpu_mut().get_data_mut().mem = mem;
        }
        // 在 DEX 注入一个未 Hook 的静态整型字段 com/test/DexNum.VAL = 34，用于同时验证回落路径
        let dex_bytes = {
            // 直接借用最小 DEX 结构：com/test/DexNum { static final int VAL = 34 }
            let strings = ["I", "Lcom/test/DexNum;", "Ljava/lang/Object;", "VAL"];
            let type_str_idxs: [u32; 3] = [0, 1, 2];
            let fields: [(u16, u16, u32); 1] = [(1, 0, 3)];
            let header_size = 112usize;
            let string_ids_off = header_size;
            let type_ids_off = string_ids_off + strings.len() * 4;
            let field_ids_off = type_ids_off + type_str_idxs.len() * 4;
            let class_defs_off = field_ids_off + fields.len() * 8;
            let data_start = class_defs_off + 32;
            let mut buf = vec![0u8; data_start];
            for (i, s) in strings.iter().enumerate() {
                let off = buf.len() as u32;
                buf[string_ids_off + i * 4..string_ids_off + i * 4 + 4]
                    .copy_from_slice(&off.to_le_bytes());
                write_uleb128(&mut buf, s.len() as u32);
                buf.extend_from_slice(s.as_bytes());
                buf.push(0);
            }
            for (i, &sidx) in type_str_idxs.iter().enumerate() {
                buf[type_ids_off + i * 4..type_ids_off + i * 4 + 4]
                    .copy_from_slice(&sidx.to_le_bytes());
            }
            for (i, &(cidx, tidx, nidx)) in fields.iter().enumerate() {
                let b = field_ids_off + i * 8;
                buf[b..b + 2].copy_from_slice(&cidx.to_le_bytes());
                buf[b + 2..b + 4].copy_from_slice(&tidx.to_le_bytes());
                buf[b + 4..b + 8].copy_from_slice(&nidx.to_le_bytes());
            }
            let cdata_off = buf.len() as u32;
            write_uleb128(&mut buf, 1);
            write_uleb128(&mut buf, 0);
            write_uleb128(&mut buf, 0);
            write_uleb128(&mut buf, 0);
            write_uleb128(&mut buf, 0);
            write_uleb128(&mut buf, 0x0019);
            let sv_off = buf.len() as u32;
            write_uleb128(&mut buf, 1);
            buf.push(0x04); // VALUE_INT, 1 byte = 34
            buf.push(expected_unhooked_sdk as u8);
            let cd = class_defs_off;
            buf[cd..cd + 4].copy_from_slice(&1u32.to_le_bytes());
            buf[cd + 8..cd + 12].copy_from_slice(&2u32.to_le_bytes());
            buf[cd + 24..cd + 28].copy_from_slice(&cdata_off.to_le_bytes());
            buf[cd + 28..cd + 32].copy_from_slice(&sv_off.to_le_bytes());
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
            buf[96..100].copy_from_slice(&1u32.to_le_bytes());
            buf[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
            buf
        };
        emu.load_dex_bytes("classes.dex", &dex_bytes).unwrap();

        let env_ptr = emu.jni().jni_env_ptr();
        let fn_find_class = jni_slot(&emu, 6);
        let fn_get_sfid = jni_slot(&emu, 144);
        let fn_get_sint = jni_slot(&emu, 150);

        let p_ver = out_addr + 0x100;
        let p_sdk = out_addr + 0x140;
        let p_sig_i = out_addr + 0x160;
        let p_dex_cls = out_addr + 0x180;
        let p_val = out_addr + 0x1C0;
        emu.uc_mut()
            .mem_write(p_ver, b"android/os/Build$VERSION\0")
            .unwrap();
        emu.uc_mut().mem_write(p_sdk, b"SDK_INT\0").unwrap();
        emu.uc_mut().mem_write(p_sig_i, b"I\0").unwrap();
        emu.uc_mut()
            .mem_write(p_dex_cls, b"com/test/DexNum\0")
            .unwrap();
        emu.uc_mut().mem_write(p_val, b"VAL\0").unwrap();

        let cls_ver = emu.call_address(fn_find_class, &[env_ptr, p_ver]).unwrap();
        let fid_sdk = emu
            .call_address(fn_get_sfid, &[env_ptr, cls_ver, p_sdk, p_sig_i])
            .unwrap();
        let cls_dex = emu
            .call_address(fn_find_class, &[env_ptr, p_dex_cls])
            .unwrap();
        let fid_val = emu
            .call_address(fn_get_sfid, &[env_ptr, cls_dex, p_val, p_sig_i])
            .unwrap();

        // Guest 函数：先后调 GetStaticIntField(Build$VERSION, SDK_INT) -> [out+0]（期望 0），
        // 再调 GetStaticIntField(DexNum, VAL) -> [out+4]（期望 34），返回二者组合
        let asm = format!(
            r#"
            stp x29, x30, [sp, #-48]!
            stp x19, x20, [sp, #16]
            stp x21, x22, [sp, #32]
            mov x19, x0
            mov x20, x1
            mov x21, x2
            mov x22, x3
            // 1) hooked SDK_INT -> 0
            mov x0, x19
            mov x1, x20
            mov x2, x21
            mov x9, #0x{fn_get_sint:x}
            blr x9
            mov x10, #0x{out_addr:x}
            str w0, [x10]
            // 2) unhooked DexNum.VAL -> 34
            mov x0, x19
            mov x1, x22
            mov x2, x4
            mov x9, #0x{fn_get_sint:x}
            blr x9
            mov x10, #0x{out_addr:x}
            str w0, [x10, #4]
            ldr w1, [x10]
            add w0, w0, w1
            ldp x21, x22, [sp, #32]
            ldp x19, x20, [sp, #16]
            ldp x29, x30, [sp], #48
            ret
            "#
        );
        let code = assemble(&asm, code_addr).unwrap();
        emu.uc_mut().mem_write(code_addr, &code).unwrap();

        emu.start_time_travel_record(RecordConfig {
            keyframe_interval: 8,
            max_insns: 0,
            capture_jni: true,
        })
        .unwrap();
        let ret = emu
            .call_address(code_addr, &[env_ptr, cls_ver, fid_sdk, cls_dex, fid_val])
            .unwrap();
        assert_eq!(ret, expected_unhooked_sdk);
        emu.stop_time_travel_record(&tape_path).unwrap();
    }

    let mut player = TimeTravelPlayer::open(&tape_path).unwrap();
    player
        .verify_determinism()
        .expect("timetravel replay of hooked GetStaticIntField==0 and DEX fallback must match exactly");
    let end = player.total_insns();
    player.seek_insn(end).unwrap();
    let mut words = [0u8; 8];
    player.emu().cpu().mem_read(out_addr, &mut words).unwrap();
    let replayed_hooked = i32::from_le_bytes(words[0..4].try_into().unwrap());
    let replayed_dex = i32::from_le_bytes(words[4..8].try_into().unwrap());
    assert_eq!(
        replayed_hooked, 0,
        "hooked SDK_INT==0 must NOT fall back to builtin 34 during replay"
    );
    assert_eq!(replayed_dex, expected_unhooked_sdk as i32);

    let _ = std::fs::remove_file(&tape_path);
}

/// 5. 回归：DEX `<clinit>` 支持 `sget-object + aput`、2D 数组、循环回边 `aput` 失效并清除旧 `Null`，以及空 ZIP 报错
#[test]
fn test_dex_clinit_2d_array_sget_aput_invalidation_and_empty_zip() {
    // 构造包含 3 个静态数组字段的 DEX：
    // - field 0 `a: [I`: new-array(2) -> sput-object a -> sget-object a -> aput(0, 11) -> aput(1, 22)
    // - field 1 `m: [[I`: outer new-array(1) -> inner new-array(2) -> aput(0, 7) -> aput-object(0, inner) -> sput-object m
    // - field 2 `b: [I` (带 static_values_off = Null): new-array(2) -> sput-object b -> if-ltz (分支/循环) -> aput -> 必须失效且不得残留 Null
    let strings = [
        "<clinit>",         // 0
        "Lcom/test/Arr;",   // 1
        "Ljava/lang/Object;", // 2
        "V",                // 3
        "[I",               // 4
        "[[I",              // 5
        "a",                // 6
        "b",                // 7
        "m",                // 8
    ];
    // type_ids: 0: com/test/Arr, 1: Object, 2: V, 3: [I, 4: [[I
    let type_str_idxs: [u32; 5] = [1, 2, 3, 4, 5];
    // proto_ids: 0: ()V
    // field_ids: 0: a:[I, 1: m:[[I, 2: b:[I
    let fields: [(u16, u16, u32); 3] = [(0, 3, 6), (0, 4, 8), (0, 3, 7)];
    // method_ids: 0: Arr.<clinit>()V

    let header_size = 112usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let proto_ids_off = type_ids_off + type_str_idxs.len() * 4;
    let field_ids_off = proto_ids_off + 12;
    let method_ids_off = field_ids_off + fields.len() * 8;
    let class_defs_off = method_ids_off + 8;
    let data_start = class_defs_off + 32;
    let mut buf = vec![0u8; data_start];

    for (i, s) in strings.iter().enumerate() {
        let off = buf.len() as u32;
        buf[string_ids_off + i * 4..string_ids_off + i * 4 + 4]
            .copy_from_slice(&off.to_le_bytes());
        write_uleb128(&mut buf, s.len() as u32);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }
    for (i, &sidx) in type_str_idxs.iter().enumerate() {
        buf[type_ids_off + i * 4..type_ids_off + i * 4 + 4].copy_from_slice(&sidx.to_le_bytes());
    }
    // proto 0: shorty=3 ("V"), return=2 (V), params=0
    buf[proto_ids_off..proto_ids_off + 4].copy_from_slice(&3u32.to_le_bytes());
    buf[proto_ids_off + 4..proto_ids_off + 8].copy_from_slice(&2u32.to_le_bytes());
    for (i, &(cidx, tidx, nidx)) in fields.iter().enumerate() {
        let b = field_ids_off + i * 8;
        buf[b..b + 2].copy_from_slice(&cidx.to_le_bytes());
        buf[b + 2..b + 4].copy_from_slice(&tidx.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&nidx.to_le_bytes());
    }
    // method 0: class=0, proto=0, name=0 ("<clinit>")
    buf[method_ids_off..method_ids_off + 2].copy_from_slice(&0u16.to_le_bytes());
    buf[method_ids_off + 2..method_ids_off + 4].copy_from_slice(&0u16.to_le_bytes());
    buf[method_ids_off + 4..method_ids_off + 8].copy_from_slice(&0u32.to_le_bytes());

    // 4-byte align before code_item
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }

    let build_clinit_dex = |code_insns: &[u16], add_null_sv_for_b: bool| -> Vec<u8> {
        let mut d = buf.clone();
        // code_item
        let c_off = d.len() as u32;
        d.extend_from_slice(&6u16.to_le_bytes()); // registers_size
        d.extend_from_slice(&0u16.to_le_bytes()); // ins_size
        d.extend_from_slice(&0u16.to_le_bytes()); // outs_size
        d.extend_from_slice(&0u16.to_le_bytes()); // tries_size
        d.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
        d.extend_from_slice(&(code_insns.len() as u32).to_le_bytes());
        for &u in code_insns {
            d.extend_from_slice(&u.to_le_bytes());
        }
        // class_data_item
        let cdata_off = d.len() as u32;
        write_uleb128(&mut d, 3); // static_fields
        write_uleb128(&mut d, 0);
        write_uleb128(&mut d, 1); // direct_methods (<clinit>)
        write_uleb128(&mut d, 0);
        // field 0, 1, 2
        write_uleb128(&mut d, 0);
        write_uleb128(&mut d, 0x0019);
        write_uleb128(&mut d, 1);
        write_uleb128(&mut d, 0x0019);
        write_uleb128(&mut d, 1);
        write_uleb128(&mut d, 0x0019);
        // method 0 (<clinit>)
        write_uleb128(&mut d, 0);
        write_uleb128(&mut d, 0x10008); // ACC_CONSTRUCTOR | ACC_STATIC
        write_uleb128(&mut d, c_off);

        let sv_off = if add_null_sv_for_b {
            let o = d.len() as u32;
            write_uleb128(&mut d, 3);
            d.push(0x1e); // VALUE_NULL for a
            d.push(0x1e); // VALUE_NULL for m
            d.push(0x1e); // VALUE_NULL for b
            o
        } else {
            0
        };

        let cd = class_defs_off;
        d[cd..cd + 4].copy_from_slice(&0u32.to_le_bytes());
        d[cd + 8..cd + 12].copy_from_slice(&1u32.to_le_bytes());
        d[cd + 24..cd + 28].copy_from_slice(&cdata_off.to_le_bytes());
        d[cd + 28..cd + 32].copy_from_slice(&sv_off.to_le_bytes());
        d[0..8].copy_from_slice(b"dex\n035\0");
        let file_size = d.len() as u32;
        d[32..36].copy_from_slice(&file_size.to_le_bytes());
        d[36..40].copy_from_slice(&112u32.to_le_bytes());
        d[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        d[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        d[60..64].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
        d[64..68].copy_from_slice(&(type_str_idxs.len() as u32).to_le_bytes());
        d[68..72].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
        d[72..76].copy_from_slice(&1u32.to_le_bytes());
        d[76..80].copy_from_slice(&(proto_ids_off as u32).to_le_bytes());
        d[80..84].copy_from_slice(&(fields.len() as u32).to_le_bytes());
        d[84..88].copy_from_slice(&(field_ids_off as u32).to_le_bytes());
        d[88..92].copy_from_slice(&1u32.to_le_bytes());
        d[92..96].copy_from_slice(&(method_ids_off as u32).to_le_bytes());
        d[96..100].copy_from_slice(&1u32.to_le_bytes());
        d[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
        d
    };

    // Case A & B: 无分支直链 sget-object + aput 与 2D 数组（同时验证 JNI GetStaticObjectField("[[I") 递归转成 IntArray）
    let straight_dex = build_clinit_dex(
        &[
            0x2012, // const/4 v0, 2
            0x0123, 0x0003, // new-array v1, v0, [I
            0x0169, 0x0000, // sput-object v1, a
            0x0262, 0x0000, // sget-object v2, a
            0x0312, // const/4 v3, 0
            0x0413, 11, // const/16 v4, 11
            0x044b, 0x0302, // aput v4, v2, v3
            0x1312, // const/4 v3, 1
            0x0413, 22, // const/16 v4, 22
            0x044b, 0x0302, // aput v4, v2, v3
            // 2D array m
            0x1012, // const/4 v0, 1
            0x0123, 0x0004, // new-array v1, v0, [[I
            0x2212, // const/4 v2, 2
            0x2323, 0x0003, // new-array v3, v2, [I
            0x0412, // const/4 v4, 0
            0x7512, // const/4 v5, 7
            0x054b, 0x0403, // aput v5, v3, v4
            0x034d, 0x0401, // aput-object v3, v1, v4
            0x0169, 0x0001, // sput-object v1, m
            0x000e, // return-void
        ],
        false,
    );
    let mut idx1 = DexIndex::new();
    idx1.add_dex_bytes(&straight_dex).unwrap();
    let cls1 = idx1.get_class("com/test/Arr").unwrap();
    assert_eq!(
        cls1.static_values.get("a"),
        Some(&DexValue::Array(vec![DexValue::Int(11), DexValue::Int(22)]))
    );
    assert_eq!(
        cls1.static_values.get("m"),
        Some(&DexValue::Array(vec![DexValue::Array(vec![
            DexValue::Int(7),
            DexValue::Int(0),
        ])]))
    );
    // 验证通过 JNI GetStaticObjectField 读取 2D 原始数组 `[[I` 时，内层元素被正确构造成 IntArray([7, 0]) 而非 NULL
    {
        let mut emu = AndroidEmulator::builder().build().unwrap();
        emu.load_dex_bytes("classes.dex", &straight_dex).unwrap();
        let scratch = 0x4840_0000u64;
        emu.uc_mut()
            .mem_map(scratch, 0x1000, Prot::READ | Prot::WRITE)
            .unwrap();
        let env_ptr = emu.jni().jni_env_ptr();
        let fn_find_class = jni_slot(&emu, 6);
        let fn_get_sfid = jni_slot(&emu, 144);
        let fn_get_sobj = jni_slot(&emu, 145);
        emu.uc_mut().mem_write(scratch, b"com/test/Arr\0").unwrap();
        emu.uc_mut().mem_write(scratch + 0x40, b"m\0").unwrap();
        emu.uc_mut().mem_write(scratch + 0x60, b"[[I\0").unwrap();
        let cls = emu
            .call_address(fn_find_class, &[env_ptr, scratch])
            .unwrap();
        let fid = emu
            .call_address(
                fn_get_sfid,
                &[env_ptr, cls, scratch + 0x40, scratch + 0x60],
            )
            .unwrap();
        let outer = emu
            .call_address(fn_get_sobj, &[env_ptr, cls, fid])
            .unwrap();
        let objs = &emu.uc().get_data().jni.objects;
        let inner_ref = match objs.get(JObjectRef(outer)) {
            Some(JObject::ObjectArray(v)) => {
                assert_eq!(v.len(), 1);
                v[0]
            }
            other => panic!("expected ObjectArray for [[I, got {other:?}"),
        };
        assert_eq!(
            objs.get(inner_ref),
            Some(&JObject::IntArray(vec![7, 0])),
            "2D primitive array [[I inner element must materialize as IntArray([7, 0])"
        );
    }

    // Case C: 分支后 aput 必须失效待提交的数组 b，并清除原 static_values_off 里的占位 Null
    let branch_dex = build_clinit_dex(
        &[
            0x2012, // const/4 v0, 2
            0x0123, 0x0003, // new-array v1, v0, [I
            0x0169, 0x0002, // sput-object v1, b
            0x0412, // const/4 v4, 0
            0x7512, // const/4 v5, 7
            0x0039, 0x0003, // if-nez v0, +3
            0x054b, 0x0401, // aput v5, v1, v4
            0x000e, // return-void
        ],
        true,
    );
    let mut idx2 = DexIndex::new();
    idx2.add_dex_bytes(&branch_dex).unwrap();
    let cls2 = idx2.get_class("com/test/Arr").unwrap();
    assert!(
        !cls2.static_values.contains_key("b"),
        "invalidated clinit array must not export half-built array or stale Null: {:?}",
        cls2.static_values
    );

    // Case D: 空 ZIP EOCD (`PK\x05\x06`) 通过 `add_dex_path` 应明确报错而非静默成功
    let empty_zip_path = temp_path("empty_apk", "apk");
    let eocd: [u8; 22] = [
        b'P', b'K', 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    std::fs::write(&empty_zip_path, eocd).unwrap();
    let mut idx3 = DexIndex::new();
    assert!(
        idx3.add_dex_path(&empty_zip_path).is_err(),
        "empty ZIP/APK with no classes*.dex must return Err"
    );
    let _ = std::fs::remove_file(&empty_zip_path);
}

/// 6. 回归：`DynamicLinker` 加载失败必须回滚状态，`DT_SONAME` 别名持久化去重
#[test]
fn test_linker_error_rollback_and_soname_alias_dedup() {
    let lib_dir = temp_path("linker_rollback_dir", "d");
    let _ = std::fs::remove_dir_all(&lib_dir);
    std::fs::create_dir_all(&lib_dir).unwrap();
    std::fs::write(lib_dir.join("libcorrupt.so"), b"\x7fELF\x02TRUNCATED").unwrap();

    let mut emu = AndroidEmulator::builder()
        .add_search_path(&lib_dir)
        .build()
        .unwrap();

    // 1) DT_SONAME 别名持久化：以路径 "libdep_real.so" 加载，DT_SONAME 为 "libdep_alias.so"
    let dep_bytes = build_minimal_aarch64_so(Some("libdep_alias.so"), &[]);
    let m1 = emu
        .load_library_bytes("libdep_real.so", &dep_bytes, false)
        .unwrap();
    assert_eq!(
        emu.linker()
            .get_module("libdep_alias.so")
            .map(|m| m.base_addr),
        Some(m1.base_addr),
        "DT_SONAME alias must resolve via get_module"
    );
    // 再次以 soname 加载必须去重复用同一基址，不能重复映射
    let m2 = emu
        .load_library_bytes("libdep_alias.so", &dep_bytes, false)
        .unwrap();
    assert_eq!(m2.base_addr, m1.base_addr);

    // .rtape v2 保存/恢复必须保留 DT_SONAME 别名映射
    let alias_tape = temp_path("linker_soname_alias", "rtape");
    let _ = std::fs::remove_file(&alias_tape);
    emu.save_tape(&alias_tape, "soname_alias").unwrap();
    let (restored, _) = AndroidEmulator::from_tape(&alias_tape, BackendKind::Unicorn).unwrap();
    assert_eq!(
        restored
            .linker()
            .get_module("libdep_alias.so")
            .map(|m| m.base_addr),
        Some(m1.base_addr),
        "DT_SONAME alias must survive .rtape v2 roundtrip"
    );
    let _ = std::fs::remove_file(&alias_tape);

    // 2) 错误回滚：libparent.so 依赖 libcorrupt.so（搜索路径中存在但字节损坏）-> 加载失败后 libparent.so 不得残留在 linker.modules
    let parent_bytes = build_minimal_aarch64_so(Some("libparent_soname.so"), &["libcorrupt.so"]);
    assert!(
        emu.load_library_bytes("libparent.so", &parent_bytes, false)
            .is_err(),
        "loading parent with corrupt DT_NEEDED must fail"
    );
    assert!(
        emu.linker().get_module("libparent.so").is_none(),
        "failed load must roll back libparent.so from linker.modules"
    );
    assert!(
        emu.linker().get_module("libparent_soname.so").is_none(),
        "failed load must roll back DT_SONAME alias"
    );

    let _ = std::fs::remove_dir_all(&lib_dir);
}

/// 7. 回归：`restore_snapshot` 恢复 `stdio_streams`/`prop_infos` 句柄表，且 `apply_device_profile` 动态刷新已缓存的 `prop_info*`
#[test]
fn test_snapshot_restores_trampoline_handles_and_profile_updates_prop_info() {
    let mut emu = AndroidEmulator::builder()
        .device_profile(DeviceProfile::xiaomi_14())
        .build()
        .unwrap();
    let scratch = 0x4820_0000u64;
    emu.uc_mut()
        .mem_map(scratch, 0x4000, Prot::READ | Prot::WRITE)
        .unwrap();

    let fn_prop_find = get_hle(&mut emu, "__system_property_find");
    let fn_prop_read = get_hle(&mut emu, "__system_property_read");
    let fn_fopen = get_hle(&mut emu, "fopen");
    let fn_fclose = get_hle(&mut emu, "fclose");
    let fn_fread = get_hle(&mut emu, "fread");
    let fn_fileno = get_hle(&mut emu, "fileno");

    let p_model = scratch;
    let p_hw = scratch + 0x40;
    let p_status = scratch + 0x80;
    let p_r = scratch + 0xC0;
    let p_out_name = scratch + 0x100;
    let p_out_val = scratch + 0x200;
    let p_read_buf = scratch + 0x300;
    emu.uc_mut()
        .mem_write(p_model, b"ro.product.model\0")
        .unwrap();
    emu.uc_mut().mem_write(p_hw, b"ro.hardware\0").unwrap();
    emu.uc_mut()
        .mem_write(p_status, b"/proc/self/status\0")
        .unwrap();
    emu.uc_mut().mem_write(p_r, b"r\0").unwrap();

    let pi_before = emu.call_address(fn_prop_find, &[p_model]).unwrap();
    assert_ne!(pi_before, 0);
    let fp_before = emu.call_address(fn_fopen, &[p_status, p_r]).unwrap();
    assert_ne!(fp_before, 0);
    let snap = emu.capture_snapshot().unwrap();

    // 快照之后先新建独立地址的 fp_after（保证 fp_after != fp_before），再关闭 fp_before 并新建 pi_after
    let fp_after = emu.call_address(fn_fopen, &[p_status, p_r]).unwrap();
    assert_ne!(fp_after, 0);
    assert_ne!(fp_after, fp_before);
    assert!((emu.call_address(fn_fileno, &[fp_after]).unwrap() as i32) >= 3);
    assert_eq!(emu.call_address(fn_fclose, &[fp_before]).unwrap(), 0);
    let pi_after = emu.call_address(fn_prop_find, &[p_hw]).unwrap();
    assert_ne!(pi_after, 0);

    // 回滚快照后，快照之后分配的 fp_after 与 pi_after 必须清除，且快照前存在的 fp_before 与其底层 VFS FD 必须同步复活可读
    emu.restore_snapshot(&snap).unwrap();
    assert!(
        emu.call_address(fn_fread, &[p_read_buf, 1, 16, fp_before])
            .unwrap()
            > 0,
        "pre-snapshot FILE* and its underlying VFS FD must both be restored on restore_snapshot"
    );
    assert_eq!(
        emu.call_address(fn_fileno, &[fp_after]).unwrap() as i32,
        -1,
        "stdio_streams created after snapshot must not survive restore_snapshot"
    );
    assert_eq!(
        emu.call_address(fn_prop_read, &[pi_after, p_out_name, p_out_val])
            .unwrap(),
        0,
        "prop_infos created after snapshot must not survive restore_snapshot"
    );

    // 切换 DeviceProfile 后，快照前持有的旧 pi_before 读取时必须反映新设备值
    emu.apply_device_profile(DeviceProfile::pixel_8_pro());
    let len = emu
        .call_address(fn_prop_read, &[pi_before, p_out_name, p_out_val])
        .unwrap();
    assert!(len > 0);
    assert_eq!(read_cstr(&emu, p_out_val), "Pixel 8 Pro");
}

/// 8. 回归：VFS `clean_path` 阻断 `..` 路径穿越与前缀越界、`resolve_at_path` (`ENOTDIR`/空路径)、`AT_SYMLINK_NOFOLLOW`/`lstat`、`/proc/self/fd` 包含网络 FD
#[test]
fn test_vfs_canonical_path_sysroot_traversal_dirfd_symlinks_and_net_fds() {
    let base_tmp = temp_path("vfs_jail", "d");
    let _ = std::fs::remove_dir_all(&base_tmp);
    let mounted = base_tmp.join("sysroot");
    std::fs::create_dir_all(&mounted).unwrap();
    std::fs::write(mounted.join("ok.txt"), b"inside").unwrap();
    std::fs::write(base_tmp.join("secret.txt"), b"outside_secret").unwrap();

    let mut emu = AndroidEmulator::builder().build().unwrap();
    emu.vfs_mut().mount_readonly("/system", &mounted);

    {
        let d = emu.uc_mut().get_data_mut();
        // 正常只读挂载可读
        let fd_ok = d.vfs.open("/system/ok.txt", &d.mem);
        assert!(fd_ok >= 3);
        assert_eq!(d.vfs.read(fd_ok as i32, 32).unwrap(), b"inside");
        let _ = d.vfs.close(fd_ok as i32);

        // Critical #3 回归：`/system/../secret.txt` 与 `/system/../../etc/hosts` 绝对不得越权读取宿主机父目录
        assert_eq!(d.vfs.open("/system/../secret.txt", &d.mem), ENOENT);
        assert!(d.vfs.stat_path("/system/../secret.txt", &d.mem).is_err());
        // `/system2/ok.txt` 不得错误匹配 `/system` 挂载点
        assert_eq!(d.vfs.open("/system2/ok.txt", &d.mem), ENOENT);

        // High #10 回归：dirfd + `../status` 正常解析；非目录 fd 返回 ENOTDIR；空路径返回 ENOENT
        let task_fd = d.vfs.open("/proc/self/task", &d.mem) as i32;
        assert!(task_fd >= 3);
        assert_eq!(
            d.vfs.resolve_at_path(task_fd, "../status"),
            Ok("/proc/self/status".to_string())
        );
        let file_fd = d.vfs.open("/proc/self/status", &d.mem) as i32;
        assert!(file_fd >= 3);
        assert_eq!(d.vfs.resolve_at_path(file_fd, "x"), Err(ENOTDIR));
        assert_eq!(d.vfs.resolve_at_path(-100, ""), Err(ENOENT));

        // AT_SYMLINK_NOFOLLOW 区分符号链接 (`S_IFLNK = 0o120000`) 与跟随目标 (`S_IFREG = 0o100000`)
        let (exe_lstat_mode, _) = d
            .vfs
            .stat_path_with_follow("/proc/self/exe", &d.mem, false)
            .unwrap();
        let (exe_stat_mode, _) = d
            .vfs
            .stat_path_with_follow("/proc/self/exe", &d.mem, true)
            .unwrap();
        assert_eq!(exe_lstat_mode & 0o170000, 0o120000);
        assert_eq!(exe_stat_mode & 0o170000, 0o100000);

        let fd_path = format!("/proc/self/fd/{file_fd}");
        let (fd_lstat_mode, _) = d
            .vfs
            .stat_path_with_follow(&fd_path, &d.mem, false)
            .unwrap();
        let (fd_stat_mode, _) = d
            .vfs
            .stat_path_with_follow(&fd_path, &d.mem, true)
            .unwrap();
        assert_eq!(fd_lstat_mode & 0o170000, 0o120000);
        assert_eq!(fd_stat_mode & 0o170000, 0o100000);

        // NetManager 活跃 FD 必须出现在 `/proc/self/fd` 列表与 `stat` 中
        let net_fd = 99;
        assert_eq!(d.vfs.net.create_eventfd(net_fd, 0, 0), i64::from(net_fd));
        let fd_entries = d.vfs.list_dir("/proc/self/fd").unwrap();
        assert!(
            fd_entries
                .iter()
                .any(|(name, dt)| name == &net_fd.to_string() && *dt == 10),
            "NetManager FD {net_fd} must appear in /proc/self/fd as DT_LNK: {fd_entries:?}"
        );
        assert_eq!(d.vfs.resolve_at_path(net_fd, "child"), Err(ENOTDIR));

        // 根挂载 `"/"` 搭配相对路径 `"../secret.txt"` 也绝不得逃逸宿主机父目录
        d.vfs.mount_readonly("/", &mounted);
        assert_eq!(d.vfs.open("../secret.txt", &d.mem), ENOENT);
        assert!(d.vfs.stat_path("../../secret.txt", &d.mem).is_err());
    }

    // 真实 HLE `lstat` vs `stat` + SVC `SYS_NEWFSTATAT(AT_SYMLINK_NOFOLLOW)` 端到端校验
    let scratch = 0x4850_0000u64;
    let code_va = 0x4851_0000u64;
    emu.uc_mut()
        .mem_map(scratch, 0x2000, Prot::READ | Prot::WRITE)
        .unwrap();
    emu.uc_mut()
        .mem_map(code_va, 0x1000, Prot::READ | Prot::EXEC)
        .unwrap();
    let p_exe = scratch;
    let p_st1 = scratch + 0x100;
    let p_st2 = scratch + 0x200;
    emu.uc_mut().mem_write(p_exe, b"/proc/self/exe\0").unwrap();
    let fn_lstat = get_hle(&mut emu, "lstat");
    let fn_stat = get_hle(&mut emu, "stat");
    assert_eq!(emu.call_address(fn_lstat, &[p_exe, p_st1]).unwrap(), 0);
    assert_eq!(emu.call_address(fn_stat, &[p_exe, p_st2]).unwrap(), 0);
    let mut m1 = [0u8; 4];
    let mut m2 = [0u8; 4];
    emu.uc().mem_read(p_st1 + 16, &mut m1).unwrap();
    emu.uc().mem_read(p_st2 + 16, &mut m2).unwrap();
    assert_eq!(u32::from_le_bytes(m1) & 0o170000, 0o120000); // S_IFLNK
    assert_eq!(u32::from_le_bytes(m2) & 0o170000, 0o100000); // S_IFREG

    // 通过真实 ARM64 `svc #0` 调用 SYS_NEWFSTATAT(AT_FDCWD, "/proc/self/exe", p_st1, AT_SYMLINK_NOFOLLOW=0x100)
    let svc_asm = r#"
        mov x8, #79
        svc #0
        ret
    "#;
    let svc_bytes = assemble(svc_asm, code_va).unwrap();
    emu.uc_mut().mem_write(code_va, &svc_bytes).unwrap();
    let p_st3 = scratch + 0x300;
    assert_eq!(
        emu.call_address(code_va, &[(-100i64) as u64, p_exe, p_st3, 0x100])
            .unwrap(),
        0
    );
    let mut m3 = [0u8; 4];
    emu.uc().mem_read(p_st3 + 16, &mut m3).unwrap();
    assert_eq!(u32::from_le_bytes(m3) & 0o170000, 0o120000);

    let _ = std::fs::remove_dir_all(&base_tmp);
}

/// 9. 回归：`dlopen("libEGL.so")`/`libGLESv2.so`、`freopen` 更新 Guest `FILE._file` 与失败清理、`getauxval` 命中不篡改 `errno`、EGL 成功重置 `last_egl_error`
#[test]
fn test_hle_dlopen_egl_freopen_file_struct_getauxval_errno_and_egl_error() {
    let mut emu = AndroidEmulator::builder()
        .device_profile(DeviceProfile::xiaomi_14())
        .build()
        .unwrap();
    let scratch = 0x4830_0000u64;
    emu.uc_mut()
        .mem_map(scratch, 0x4000, Prot::READ | Prot::WRITE)
        .unwrap();

    let fn_dlopen = get_hle(&mut emu, "dlopen");
    let fn_dlsym = get_hle(&mut emu, "dlsym");
    let fn_fopen = get_hle(&mut emu, "fopen");
    let fn_freopen = get_hle(&mut emu, "freopen");
    let fn_fileno = get_hle(&mut emu, "fileno");
    let fn_getauxval = get_hle(&mut emu, "getauxval");
    let fn_errno_loc = get_hle(&mut emu, "__errno");
    let fn_egl_dpy = get_hle(&mut emu, "eglGetDisplay");
    let fn_egl_qstr = get_hle(&mut emu, "eglQueryString");
    let fn_egl_err = get_hle(&mut emu, "eglGetError");

    let write_s = |emu: &mut AndroidEmulator, off: u64, s: &str| -> u64 {
        let p = scratch + off;
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        emu.uc_mut().mem_write(p, &b).unwrap();
        p
    };

    // 1) dlopen("libEGL.so") / dlopen("libGLESv2.so") + dlsym("glGetString")
    let p_egl = write_s(&mut emu, 0x00, "libEGL.so");
    let p_gles = write_s(&mut emu, 0x20, "libGLESv2.so");
    let p_glstr = write_s(&mut emu, 0x40, "glGetString");
    let h_egl = emu.call_address(fn_dlopen, &[p_egl, 0]).unwrap();
    let h_gles = emu.call_address(fn_dlopen, &[p_gles, 0]).unwrap();
    assert_ne!(h_egl, 0);
    assert_ne!(h_gles, 0);
    let gl_sym = emu.call_address(fn_dlsym, &[h_gles, p_glstr]).unwrap();
    assert_ne!(gl_sym, 0);
    let renderer_ptr = emu.call_address(gl_sym, &[0x1F01]).unwrap();
    assert_eq!(read_cstr(&emu, renderer_ptr), "Adreno (TM) 750");

    // 2) freopen 成功时同步更新 Guest FILE._file (+0x00 & +0x12)，失败时清除旧流
    let p_f1 = write_s(&mut emu, 0x80, "/proc/self/status");
    let p_f2 = write_s(&mut emu, 0xC0, "/proc/self/cmdline");
    let p_missing = write_s(&mut emu, 0x100, "/no/such/file");
    let p_r = write_s(&mut emu, 0x140, "r");
    let fp = emu.call_address(fn_fopen, &[p_f1, p_r]).unwrap();
    assert_ne!(fp, 0);
    let fd1 = emu.call_address(fn_fileno, &[fp]).unwrap() as i32;
    let fp2 = emu.call_address(fn_freopen, &[p_f2, p_r, fp]).unwrap();
    assert_eq!(fp2, fp);
    let fd2 = emu.call_address(fn_fileno, &[fp2]).unwrap() as i32;
    assert_ne!(fd2, fd1);
    let mut fd_off0 = [0u8; 4];
    let mut fd_off12 = [0u8; 2];
    emu.uc().mem_read(fp2, &mut fd_off0).unwrap();
    emu.uc().mem_read(fp2 + 0x12, &mut fd_off12).unwrap();
    assert_eq!(i32::from_le_bytes(fd_off0), fd2);
    assert_eq!(i16::from_le_bytes(fd_off12), fd2 as i16);
    // 验证 152B FILE 结构体其余字节已清零
    let file_tail = emu.uc().mem_read_as_vec(fp2 + 0x14, 152 - 0x14).unwrap();
    assert!(file_tail.iter().all(|&b| b == 0));

    assert_eq!(
        emu.call_address(fn_freopen, &[p_missing, p_r, fp2]).unwrap(),
        0
    );
    assert_eq!(
        emu.call_address(fn_fileno, &[fp2]).unwrap() as i32,
        -1,
        "failed freopen must invalidate old FILE* entry"
    );
    // 对已失效的 stale fp2 再次 freopen 合法文件必须拒绝（不得向已释放堆块写 152B）
    assert_eq!(
        emu.call_address(fn_freopen, &[p_f1, p_r, fp2]).unwrap(),
        0
    );

    // 3) getauxval 命中时不篡改既有 errno，仅未命中时设为 ENOENT (2)
    let errno_ptr = emu.call_address(fn_errno_loc, &[]).unwrap();
    emu.uc_mut()
        .mem_write(errno_ptr, &42i32.to_le_bytes())
        .unwrap();
    assert_eq!(emu.call_address(fn_getauxval, &[16]).unwrap(), 0);
    let mut eb = [0u8; 4];
    emu.uc().mem_read(errno_ptr, &mut eb).unwrap();
    assert_eq!(
        i32::from_le_bytes(eb),
        42,
        "getauxval hit must preserve existing errno"
    );
    assert_eq!(emu.call_address(fn_getauxval, &[9999]).unwrap(), 0);
    emu.uc().mem_read(errno_ptr, &mut eb).unwrap();
    assert_eq!(i32::from_le_bytes(eb), 2); // ENOENT

    // 4) EGL 失败确设置 0x3008，随后调用成功 EGL API 必须将 last_egl_error 复位为 EGL_SUCCESS (0x3000)
    assert_eq!(emu.call_address(fn_egl_qstr, &[0, 0x3053]).unwrap(), 0);
    assert_eq!(emu.call_address(fn_egl_err, &[]).unwrap(), 0x3008);
    assert_eq!(emu.call_address(fn_egl_qstr, &[0, 0x3053]).unwrap(), 0); // sets 0x3008 again
    assert_ne!(emu.call_address(fn_egl_dpy, &[0]).unwrap(), 0); // succeeds -> resets 0x3000
    assert_eq!(emu.call_address(fn_egl_err, &[]).unwrap(), 0x3000);
}

/// 10. 回归：非对齐 RC4 `S[256]` 前后紧邻 `x/y` 结构体字段写入（`max_addr - min_addr >= 258`）仍须检出
#[test]
fn test_rc4_unaligned_with_adjacent_xy_context_bytes() {
    let dir = temp_path("rc4_xy_ctx", "d");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let idx_path = dir.join("rc4.idx");
    let ext_path = dir.join("rc4.ext");

    let mut emu = AndroidEmulator::builder().build().unwrap();
    let code_base = 0x5400_0000u64;
    let data_base = 0x5410_0000u64;
    emu.uc_mut()
        .mem_map(code_base, 0x4000, Prot::READ | Prot::EXEC)
        .unwrap();
    emu.uc_mut()
        .mem_map(data_base, 0x4000, Prot::READ | Prot::WRITE)
        .unwrap();

    // struct rc4_ctx { uint8_t x; uint8_t y; uint8_t S[256]; uint8_t tail; } 位于 data_base + 0x7E
    // 则 x @ +0x7E, y @ +0x7F, S[0..256] @ +0x80..+0x17F, tail @ +0x180 -> 跨 256B 页且跨度为 259B (>256B)
    let ctx_addr = data_base + 0x7E;
    let s_addr = data_base + 0x80;
    let tail_addr = data_base + 0x180;

    let asm = r#"
        // 写入结构体头尾上下文单字节字段 (x, y, tail)
        mov w7, #1
        strb w7, [x0]
        mov w7, #2
        strb w7, [x0, #1]
        mov w7, #3
        strb w7, [x2]

        // 初始化 S[0..256]
        mov x3, #0
    init_loop:
        cmp x3, #256
        b.ge rc4_ksa
        strb w3, [x1, x3]
        add x3, x3, #1
        b init_loop

    rc4_ksa:
        mov x3, #0
        mov x4, #0
    ksa_loop:
        cmp x3, #256
        b.ge done
        ldrb w5, [x1, x3]
        add w4, w4, w5
        add w4, w4, #41
        and w4, w4, #255
        mov x6, x4
        ldrb w7, [x1, x6]
        strb w7, [x1, x3]
        strb w5, [x1, x6]
        add x3, x3, #1
        b ksa_loop
    done:
        ret
    "#;
    let bytes = assemble(asm, code_base).unwrap();
    emu.uc_mut().mem_write(code_base, &bytes).unwrap();

    let tracer =
        BinaryTracer::new_dual_mmap(&idx_path, &ext_path, 32768, 65536, TraceLevel::Full).unwrap();
    emu.set_tracer(tracer).unwrap();
    emu.call_address(code_addr_or(code_base), &[ctx_addr, s_addr, tail_addr])
        .unwrap();
    emu.detach_tracer().unwrap();

    let reader = TraceReader::open(&idx_path, Some(&ext_path)).unwrap();
    let groups = reader.scan_crypto();
    assert!(
        groups.iter().any(|g| g.algorithm == "RC4 (256B-State)"),
        "unaligned RC4 S[256] with adjacent x/y/tail writes must still be detected: {groups:?}"
    );

    // 负向回归：单遍写入 440 字节非 ASCII 数据跨越两个 256B 页（每偏移仅写 1 次，无置换覆写）绝对不得误报 RC4
    let idx_neg = dir.join("copy_neg.idx");
    let ext_neg = dir.join("copy_neg.ext");
    let copy_code = code_base + 0x1000;
    let copy_dst = data_base + 0x1000;
    let copy_asm = r#"
        mov x2, #0
    copy_loop:
        cmp x2, #440
        b.ge copy_done
        and w3, w2, #255
        strb w3, [x0, x2]
        add x2, x2, #1
        b copy_loop
    copy_done:
        ret
    "#;
    let copy_bytes = assemble(copy_asm, copy_code).unwrap();
    emu.uc_mut().mem_write(copy_code, &copy_bytes).unwrap();
    let tracer2 =
        BinaryTracer::new_dual_mmap(&idx_neg, &ext_neg, 16384, 32768, TraceLevel::Full).unwrap();
    emu.set_tracer(tracer2).unwrap();
    emu.call_address(copy_code, &[copy_dst]).unwrap();
    emu.detach_tracer().unwrap();
    let reader2 = TraceReader::open(&idx_neg, Some(&ext_neg)).unwrap();
    let groups2 = reader2.scan_crypto();
    assert!(
        !groups2.iter().any(|g| g.algorithm.contains("RC4")),
        "single-pass 440B cross-page binary copy must NOT false-positive as RC4: {groups2:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[inline]
fn code_addr_or(a: u64) -> u64 {
    a
}

/// 11. 回归：JS `mem.writeU8`/`writeU16` 拒绝小数与不安全整数，JS JNI Hook 返回 `thisObj` 后遭遇 Guest `DeleteLocalRef` 不得销毁本体
#[cfg(feature = "js")]
#[test]
fn test_js_write_u8_u16_safe_int_and_jni_hook_return_this_refcount() {
    use runidbg_arm64_emu_tracer::script::JsRunner;

    let script = r#"
        const emu = Emu.create({ packageName: "com.test.review.js" });
        const buf = emu.mem.alloc(32);

        // 1) writeU8 / writeU16 拒绝小数与超出安全整数范围的 number
        for (const bad of [1.5, -0.25, 1e20, -1e20, NaN, Infinity]) {
            let threw8 = false;
            try { emu.mem.writeU8(buf, bad); } catch (e) { threw8 = e instanceof TypeError; }
            if (!threw8) throw new Error("writeU8 should throw TypeError for " + bad);

            let threw16 = false;
            try { emu.mem.writeU16(buf, bad); } catch (e) { threw16 = e instanceof TypeError; }
            if (!threw16) throw new Error("writeU16 should throw TypeError for " + bad);
        }
        emu.mem.writeU8(buf, 0xFE);
        emu.mem.writeU16(buf + 2, 0x1234n);
        if (emu.mem.readU8(buf) !== 0xFE || emu.mem.readU16(buf + 2) !== 0x1234) {
            throw new Error("valid writeU8/writeU16 roundtrip failed");
        }

        // 2) JS JNI Hook 返回既有 thisObj，Guest 随后 DeleteLocalRef(ret) 时 thisObj 本体必须保持存活
        const envPtr = emu.jni.envPtr;
        const jniTable = emu.mem.readU64(envPtr);
        const fnFindClass = emu.mem.readU64(jniTable + 6n * 8n);
        const fnDelLocal = emu.mem.readU64(jniTable + 23n * 8n);
        const fnGetMid = emu.mem.readU64(jniTable + 33n * 8n);
        const fnCallObj = emu.mem.readU64(jniTable + 34n * 8n);
        const fnRefType = emu.mem.readU64(jniTable + 232n * 8n);
        const ws = (s) => { const p = emu.mem.alloc(s.length + 1); emu.mem.writeCString(p, s); return p; };

        emu.jni.hook("com/test/Chain", {
            self(thisObj) {
                return thisObj;
            },
        });
        const obj = emu.jni.newObject("com/test/Chain", { tag: "alive" });
        const cls = emu.call(fnFindClass, envPtr, ws("com/test/Chain"));
        const mid = emu.call(fnGetMid, envPtr, cls, ws("self"), ws("()Lcom/test/Chain;"));
        const ret = emu.call(fnCallObj, envPtr, obj, mid);
        if (ret !== obj) throw new Error("expected chained return of thisObj");
        emu.call(fnDelLocal, envPtr, ret);
        if (emu.call(fnRefType, envPtr, obj) !== 1) {
            throw new Error("thisObj was prematurely freed after DeleteLocalRef(ret)!");
        }

        // 3) format_js_error 遇到 message/stack getter 二次抛错时不得遗留悬空异常污染后续 JS 执行
        const hookCode = 0xdead1400;
        emu.mem.patchAsm(hookCode, "mov x0, #99; ret");
        emu.hook.replace(hookCode, () => {
            const badErr = new Error("base");
            Object.defineProperty(badErr, "message", { get() { throw new Error("nested_boom"); } });
            Object.defineProperty(badErr, "stack", { get() { throw new Error("nested_stack"); } });
            throw badErr;
        });
        emu.call(hookCode);
        // 后续 JS 表达式必须完全正常，不受嵌套异常污染
        if (emu.mem.readU8(buf) !== 0xFE) {
            throw new Error("JS context corrupted after nested exception in format_js_error");
        }
    "#;
    JsRunner::run_source_with_args(script, &[]).expect("JS review regression test failed");

    // 4) JS emu.loadDex 遇空 APK/ZIP (PK\x05\x06) 必须抛出错误而非静默返回 0
    let empty_apk = temp_path("js_empty_apk", "apk");
    let eocd: [u8; 22] = [
        b'P', b'K', 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    std::fs::write(&empty_apk, eocd).unwrap();
    let empty_script = format!(
        r#"
        const emu = Emu.create({{ packageName: "com.test.emptyapk" }});
        let threw = false;
        try {{
            emu.loadDex({apk:?});
        }} catch (e) {{
            threw = true;
        }}
        if (!threw) throw new Error("emu.loadDex on empty APK must throw");
        "#,
        apk = empty_apk.to_string_lossy()
    );
    JsRunner::run_source_with_args(&empty_script, &[]).expect("JS empty APK test failed");
    let _ = std::fs::remove_file(&empty_apk);
}
