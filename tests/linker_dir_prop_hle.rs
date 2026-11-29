use std::collections::HashMap;

use runidbg_arm64_emu_tracer::loader::trampoline::DlModuleEntry;
use runidbg_arm64_emu_tracer::loader::HleBuiltin;
use runidbg_arm64_emu_tracer::memory::MemoryManager;
use runidbg_arm64_emu_tracer::AndroidEmulator;
use unicorn_engine::unicorn_const::Prot;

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

fn read_cstr(emu: &AndroidEmulator, addr: u64) -> String {
    let bytes = emu.uc().mem_read_as_vec(addr, 128).unwrap();
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[test]
fn dlopen_dlsym_dladdr_and_dl_iterate_phdr() {
    let mut emu = AndroidEmulator::builder().build().expect("build emu");

    // 注册模拟模块 libdemo.so (base=0x4000_0000, demo_fn=0x4000_1200)
    let mut syms = HashMap::new();
    syms.insert("demo_fn".to_string(), 0x4000_1200);
    emu.uc_mut()
        .get_data_mut()
        .trampolines
        .register_loaded_module(DlModuleEntry {
            name: "libdemo.so".to_string(),
            base_addr: 0x4000_0000,
            image_size: 0x10000,
            phdr_addr: 0x4000_0040,
            phnum: 6,
            symbols: syms,
        });

    let scratch = 0x4800_0000u64;
    emu.uc_mut()
        .mem_map(scratch, 0x4000, Prot::READ | Prot::WRITE)
        .unwrap();

    let p_demo = scratch;
    let p_demo_fn = scratch + 0x40;
    let p_libc = scratch + 0x80;
    let p_strlen = scratch + 0xC0;
    let p_hello = scratch + 0x100;
    let p_dlinfo = scratch + 0x200;
    let p_cookie = scratch + 0x300;
    emu.uc_mut().mem_write(p_demo, b"libdemo.so\0").unwrap();
    emu.uc_mut().mem_write(p_demo_fn, b"demo_fn\0").unwrap();
    emu.uc_mut().mem_write(p_libc, b"libc.so\0").unwrap();
    emu.uc_mut().mem_write(p_strlen, b"strlen\0").unwrap();
    emu.uc_mut().mem_write(p_hello, b"hello\0").unwrap();

    let fn_dlopen = get_hle(&mut emu, "dlopen");
    let fn_dlsym = get_hle(&mut emu, "dlsym");
    let fn_dlclose = get_hle(&mut emu, "dlclose");
    let fn_dladdr = get_hle(&mut emu, "dladdr");
    let fn_dl_iter = get_hle(&mut emu, "dl_iterate_phdr");

    // 1. dlopen("libdemo.so") + dlsym(h, "demo_fn")
    let h_demo = emu.call_address(fn_dlopen, &[p_demo, 0]).unwrap();
    assert_ne!(h_demo, 0);
    let sym_addr = emu.call_address(fn_dlsym, &[h_demo, p_demo_fn]).unwrap();
    assert_eq!(sym_addr, 0x4000_1200);
    assert_eq!(emu.call_address(fn_dlclose, &[h_demo]).unwrap(), 0);

    // 2. dlopen("libc.so") + dlsym(h, "strlen") -> 可直接调用的真实 HLE 跳板
    let h_libc = emu.call_address(fn_dlopen, &[p_libc, 0]).unwrap();
    assert_ne!(h_libc, 0);
    let strlen_addr = emu.call_address(fn_dlsym, &[h_libc, p_strlen]).unwrap();
    assert_ne!(strlen_addr, 0);
    assert_eq!(emu.call_address(strlen_addr, &[p_hello]).unwrap(), 5);

    // 3. dladdr(0x4000_1208, &Dl_info)
    let ok = emu
        .call_address(fn_dladdr, &[0x4000_1208, p_dlinfo])
        .unwrap();
    assert_eq!(ok, 1);
    let raw_info = emu.uc().mem_read_as_vec(p_dlinfo, 32).unwrap();
    let dli_fname = u64::from_le_bytes(raw_info[0..8].try_into().unwrap());
    let dli_fbase = u64::from_le_bytes(raw_info[8..16].try_into().unwrap());
    let dli_sname = u64::from_le_bytes(raw_info[16..24].try_into().unwrap());
    let dli_saddr = u64::from_le_bytes(raw_info[24..32].try_into().unwrap());
    assert_eq!(read_cstr(&emu, dli_fname), "libdemo.so");
    assert_eq!(dli_fbase, 0x4000_0000);
    assert_eq!(read_cstr(&emu, dli_sname), "demo_fn");
    assert_eq!(dli_saddr, 0x4000_1200);

    // 4. dl_iterate_phdr(cb, cookie): cb 读取 info->dlpi_addr ([x0]) 存进 [x2]，返回 7 提前终止
    // 4. dl_iterate_phdr 回调：保存 dlpi_addr (+0), dlpi_phdr (+16), dlpi_phnum (+24) 并返回 7 提前终止
    let cb_addr = 0xdead_1300u64;
    let cb_insns: [u32; 8] = [
        0xF940_0003, // ldr x3, [x0]          (dlpi_addr)
        0xF900_0043, // str x3, [x2]
        0xF940_0804, // ldr x4, [x0, #16]     (dlpi_phdr)
        0xF900_0444, // str x4, [x2, #8]
        0x7940_3005, // ldrh w5, [x0, #24]    (dlpi_phnum)
        0x7900_2045, // strh w5, [x2, #16]
        0xD280_00E0, // mov x0, #7
        0xD65F_03C0, // ret
    ];
    for (i, insn) in cb_insns.iter().enumerate() {
        emu.uc_mut()
            .mem_write(cb_addr + (i as u64) * 4, &insn.to_le_bytes())
            .unwrap();
    }
    let iter_ret = emu.call_address(fn_dl_iter, &[cb_addr, p_cookie]).unwrap();
    assert_eq!(iter_ret, 7);
    let cookie_bytes = emu.uc().mem_read_as_vec(p_cookie, 24).unwrap();
    let seen_base = u64::from_le_bytes(cookie_bytes[0..8].try_into().unwrap());
    let seen_phdr = u64::from_le_bytes(cookie_bytes[8..16].try_into().unwrap());
    let seen_phnum = u16::from_le_bytes(cookie_bytes[16..18].try_into().unwrap());
    assert_eq!(seen_base, 0x4000_0000);
    assert_eq!(seen_phdr, 0x4000_0040);
    assert_eq!(seen_phnum, 6);
}

#[test]
fn opendir_readdir_and_system_property_find_read_callback() {
    let mut emu = AndroidEmulator::builder().build().expect("build emu");
    emu.vfs_mut()
        .add_overlay_file("/data/local/tmp/alpha.txt", b"111".to_vec());
    emu.vfs_mut()
        .add_overlay_file("/data/local/tmp/beta.txt", b"222".to_vec());
    emu.vfs_mut()
        .set_property("ro.product.model", "Pixel 9 Pro");

    let scratch = 0x4900_0000u64;
    emu.uc_mut()
        .mem_map(scratch, 0x4000, Prot::READ | Prot::WRITE)
        .unwrap();

    let p_dir = scratch;
    let p_prop_key = scratch + 0x100;
    let p_name_out = scratch + 0x200;
    let p_val_out = scratch + 0x300;
    let p_cookie = scratch + 0x400;
    emu.uc_mut()
        .mem_write(p_dir, b"/data/local/tmp\0")
        .unwrap();
    emu.uc_mut()
        .mem_write(p_prop_key, b"ro.product.model\0")
        .unwrap();

    let fn_opendir = get_hle(&mut emu, "opendir");
    let fn_readdir = get_hle(&mut emu, "readdir");
    let fn_rewinddir = get_hle(&mut emu, "rewinddir");
    let fn_closedir = get_hle(&mut emu, "closedir");
    let fn_prop_find = get_hle(&mut emu, "__system_property_find");
    let fn_prop_read = get_hle(&mut emu, "__system_property_read");
    let fn_prop_cb = get_hle(&mut emu, "__system_property_read_callback");

    // 1. opendir + readdir + rewinddir + closedir
    let dirp = emu.call_address(fn_opendir, &[p_dir]).unwrap();
    assert_ne!(dirp, 0);
    let mut names = Vec::new();
    loop {
        let ent = emu.call_address(fn_readdir, &[dirp]).unwrap();
        if ent == 0 {
            break;
        }
        names.push(read_cstr(&emu, ent + 19));
    }
    assert!(names.contains(&".".to_string()));
    assert!(names.contains(&"..".to_string()));
    assert!(names.contains(&"alpha.txt".to_string()));
    assert!(names.contains(&"beta.txt".to_string()));

    let _ = emu.call_address(fn_rewinddir, &[dirp]).unwrap();
    let first_again = emu.call_address(fn_readdir, &[dirp]).unwrap();
    assert_eq!(read_cstr(&emu, first_again + 19), ".");
    assert_eq!(emu.call_address(fn_closedir, &[dirp]).unwrap(), 0);

    // 2. __system_property_find + __system_property_read + __system_property_read_callback
    let pi = emu.call_address(fn_prop_find, &[p_prop_key]).unwrap();
    assert_ne!(pi, 0);
    let vlen = emu
        .call_address(fn_prop_read, &[pi, p_name_out, p_val_out])
        .unwrap();
    assert_eq!(vlen, "Pixel 9 Pro".len() as u64);
    assert_eq!(read_cstr(&emu, p_name_out), "ro.product.model");
    assert_eq!(read_cstr(&emu, p_val_out), "Pixel 9 Pro");

    // cb(cookie=x0, name=x1, value=x2, serial=x3): 将 x2 (value_ptr) 存进 [x0]
    let cb_addr = 0xdead_1340u64;
    let cb_insns: [u32; 2] = [
        0xF900_0002, // str x2, [x0]
        0xD65F_03C0, // ret
    ];
    for (i, insn) in cb_insns.iter().enumerate() {
        emu.uc_mut()
            .mem_write(cb_addr + (i as u64) * 4, &insn.to_le_bytes())
            .unwrap();
    }
    let _ = emu
        .call_address(fn_prop_cb, &[pi, cb_addr, p_cookie])
        .unwrap();
    let seen_val_ptr = u64::from_le_bytes(
        emu.uc()
            .mem_read_as_vec(p_cookie, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(read_cstr(&emu, seen_val_ptr), "Pixel 9 Pro");
}

/// 构造最小合法 AArch64 ET_DYN ELF64（含 PT_LOAD + PT_DYNAMIC + 指定的 DT_NEEDED 列表）
fn build_minimal_aarch64_so(needed: &[&str]) -> Vec<u8> {
    // Layout:
    // 0x000..0x040: Elf64_Ehdr (64B)
    // 0x040..0x0B0: 2 * Elf64_Phdr (PT_LOAD + PT_DYNAMIC, 2 * 56B = 112B)
    // 0x100..: .dynstr
    // 0x200..: .dynamic (DT_STRTAB, DT_STRSZ, DT_SYMTAB, DT_SYMENT, DT_NEEDED..., DT_NULL)
    let mut buf = vec![0u8; 0x1000];
    let strtab_off = 0x100usize;
    let mut str_pos = strtab_off + 1; // index 0 = ""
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
        (6, 0x300),             // DT_SYMTAB (empty null sym)
        (11, 24),               // DT_SYMENT
    ];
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

    // Elf64_Ehdr
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[32..40].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    // Phdr 0: PT_LOAD (offset=0, vaddr=0, filesz=0x1000, memsz=0x1000, PF_R|PF_X)
    let p0 = 0x40;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    buf[p0 + 32..p0 + 40].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
    buf[p0 + 40..p0 + 48].copy_from_slice(&0x1000u64.to_le_bytes()); // p_memsz
    buf[p0 + 48..p0 + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    // Phdr 1: PT_DYNAMIC
    let p1 = 0x40 + 56;
    buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
    buf[p1 + 4..p1 + 8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
    buf[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 24..p1 + 32].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&dyn_sz.to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&dyn_sz.to_le_bytes());
    buf[p1 + 48..p1 + 56].copy_from_slice(&8u64.to_le_bytes());

    buf
}

#[test]
fn linker_cyclic_dt_needed_does_not_stack_overflow_and_sets_phdr() {
    // 构造 A <-> B 循环依赖 + A 自依赖
    let lib_a = build_minimal_aarch64_so(&["libb.so", "liba.so"]);
    let lib_b = build_minimal_aarch64_so(&["liba.so"]);

    let dir = std::env::temp_dir().join(format!("runidbg_cycle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path_a = dir.join("liba.so");
    let path_b = dir.join("libb.so");
    std::fs::write(&path_a, &lib_a).unwrap();
    std::fs::write(&path_b, &lib_b).unwrap();

    let mut emu = AndroidEmulator::builder()
        .add_search_path(&dir)
        .build()
        .expect("build emu");
    let mod_a = emu
        .load_library(&path_a)
        .expect("cyclic DT_NEEDED should load cleanly without stack overflow");
    assert_eq!(mod_a.phdr_addr, mod_a.base_addr + 0x40);
    assert_eq!(mod_a.phnum, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proc_status_seccomp_task_dir_popen_egl_and_auxv_hle() {
    use runidbg_arm64_emu_tracer::os::DeviceProfile;

    let mut emu = AndroidEmulator::builder()
        .package_name("com.example.probe")
        .device_profile(DeviceProfile::xiaomi_14())
        .build()
        .expect("build emu");

    // 1. /proc/self/status 含 Seccomp: 2；/proc/self/task/<pid>/comm 可枚举且与进程名一致
    let pid = emu.vfs().pid;
    let task_entries = emu
        .vfs()
        .list_dir("/proc/self/task")
        .expect("/proc/self/task should exist");
    assert!(
        task_entries.iter().any(|(n, dt)| *n == pid.to_string() && *dt == 4),
        "task_entries={task_entries:?}"
    );

    let scratch = 0x4920_0000u64;
    emu.uc_mut()
        .mem_map(scratch, 0x4000, Prot::READ | Prot::WRITE)
        .unwrap();
    let mut ws = |off: u64, s: &str| -> u64 {
        let mut bs = s.as_bytes().to_vec();
        bs.push(0);
        emu.uc_mut().mem_write(scratch + off, &bs).unwrap();
        scratch + off
    };

    let p_status = ws(0x000, "/proc/self/status");
    let p_comm = ws(0x040, &format!("/proc/self/task/{pid}/comm"));
    let p_mode_r = ws(0x080, "r");
    let p_which_su = ws(0x0A0, "which su");
    let p_uname_cmd = ws(0x0C0, "uname -m");
    let p_bad_mode = ws(0x0E0, "rw");
    let out_buf = scratch + 0x200;

    let fn_fopen = get_hle(&mut emu, "fopen");
    let fn_fread = get_hle(&mut emu, "fread");
    let fn_fclose = get_hle(&mut emu, "fclose");
    let fn_popen = get_hle(&mut emu, "popen");
    let fn_pclose = get_hle(&mut emu, "pclose");
    let fn_getauxval = get_hle(&mut emu, "getauxval");
    let fn_egl_dpy = get_hle(&mut emu, "eglGetDisplay");
    let fn_egl_init = get_hle(&mut emu, "eglInitialize");
    let fn_egl_qstr = get_hle(&mut emu, "eglQueryString");
    let fn_gl_str = get_hle(&mut emu, "glGetString");

    // 读 /proc/self/status 验证 Seccomp:\t2
    let fp_s = emu.call_address(fn_fopen, &[p_status, p_mode_r]).unwrap();
    assert_ne!(fp_s, 0);
    let n_s = emu
        .call_address(fn_fread, &[out_buf, 1, 512, fp_s])
        .unwrap() as usize;
    let status_text = String::from_utf8(emu.uc().mem_read_as_vec(out_buf, n_s).unwrap()).unwrap();
    assert!(status_text.contains("Seccomp:\t2\n"), "status={status_text}");
    assert_eq!(emu.call_address(fn_fclose, &[fp_s]).unwrap(), 0);

    // 读 /proc/self/task/<pid>/comm（按 Linux TASK_COMM_LEN 15 字节尾截断）
    let fp_c = emu.call_address(fn_fopen, &[p_comm, p_mode_r]).unwrap();
    assert_ne!(fp_c, 0);
    let n_c = emu
        .call_address(fn_fread, &[out_buf, 1, 128, fp_c])
        .unwrap() as usize;
    let comm_text = String::from_utf8(emu.uc().mem_read_as_vec(out_buf, n_c).unwrap()).unwrap();
    assert_eq!(comm_text, "m.example.probe\n");
    assert_eq!(emu.call_address(fn_fclose, &[fp_c]).unwrap(), 0);
    // 确认 opendir/open 目录不会误记入 missing_files，且目录 fstat 返回 S_IFDIR
    let task_fd = {
        let data = emu.uc_mut().get_data_mut();
        data.vfs.open("/proc/self/task", &data.mem)
    };
    assert!(task_fd >= 0);
    let (dir_mode, _) = emu.vfs().fstat_fd(task_fd as i32).unwrap();
    assert_eq!(dir_mode & 0o170000, 0o040000, "dir fstat must return S_IFDIR");
    assert_eq!(
        emu.vfs().readlink(&format!("/proc/self/fd/{task_fd}")).unwrap(),
        "/proc/self/task"
    );
    assert_eq!(
        emu.vfs()
            .resolve_at_path(task_fd as i32, &format!("{pid}/comm"))
            .unwrap(),
        format!("/proc/self/task/{pid}/comm")
    );
    assert_eq!(emu.vfs_mut().close(task_fd as i32), 0);
    assert!(
        !emu.diag()
            .snapshot()
            .missing_files
            .iter()
            .any(|(p, _)| p == "/proc/self/task"),
        "known directory /proc/self/task must not be recorded as missing"
    );

    // 2. popen / pclose：未配置只读命令默认空输出 + wait status 1<<8；自定义命令输出返回 0；非法 mode 返回 NULL
    assert_eq!(emu.call_address(fn_popen, &[p_which_su, p_bad_mode]).unwrap(), 0);
    let pp1 = emu.call_address(fn_popen, &[p_which_su, p_mode_r]).unwrap();
    assert_ne!(pp1, 0);
    assert_eq!(
        emu.call_address(fn_fread, &[out_buf, 1, 64, pp1]).unwrap(),
        0
    );
    assert_eq!(emu.call_address(fn_pclose, &[pp1]).unwrap(), 1 << 8);

    emu.vfs_mut().set_popen_output("uname -m", b"aarch64\n".to_vec());
    let pp2 = emu.call_address(fn_popen, &[p_uname_cmd, p_mode_r]).unwrap();
    let n_p2 = emu.call_address(fn_fread, &[out_buf, 1, 64, pp2]).unwrap() as usize;
    let p2_text = String::from_utf8(emu.uc().mem_read_as_vec(out_buf, n_p2).unwrap()).unwrap();
    assert_eq!(p2_text, "aarch64\n");
    assert_eq!(emu.call_address(fn_pclose, &[pp2]).unwrap(), 0);

    // 3. EGL / GLESv2 桩关联 Xiaomi 14 DeviceProfile (Adreno 750)，含错误码、glGetIntegerv 与快照回滚/画像切换防 UAF
    let fn_egl_err = get_hle(&mut emu, "eglGetError");
    let fn_gl_int = get_hle(&mut emu, "glGetIntegerv");
    assert_eq!(emu.call_address(fn_egl_qstr, &[0, 0x3053]).unwrap(), 0);
    assert_eq!(emu.call_address(fn_egl_err, &[]).unwrap(), 0x3008); // EGL_BAD_DISPLAY
    assert_eq!(emu.call_address(fn_egl_err, &[]).unwrap(), 0x3000); // reset to EGL_SUCCESS

    let snap_before_gl = emu.capture_snapshot().unwrap();
    let dpy = emu.call_address(fn_egl_dpy, &[0]).unwrap();
    assert_ne!(dpy, 0);
    let p_maj = scratch + 0x500;
    let p_min = scratch + 0x504;
    assert_eq!(
        emu.call_address(fn_egl_init, &[dpy, p_maj, p_min]).unwrap(),
        1
    );
    let egl_vendor_ptr = emu.call_address(fn_egl_qstr, &[dpy, 0x3053]).unwrap();
    assert_eq!(read_cstr(&emu, egl_vendor_ptr), "Android");
    let gl_vendor_ptr = emu.call_address(fn_gl_str, &[0x1F00]).unwrap();
    let gl_renderer_ptr = emu.call_address(fn_gl_str, &[0x1F01]).unwrap();
    assert_eq!(read_cstr(&emu, gl_vendor_ptr), "Qualcomm");
    assert_eq!(read_cstr(&emu, gl_renderer_ptr), "Adreno (TM) 750");

    // 验证 glGetIntegerv 未知 pname 不破坏原值，GL_MAJOR_VERSION=3
    let p_int = scratch + 0x520;
    emu.uc_mut().mem_write(p_int, &0x1234_5678i32.to_le_bytes()).unwrap();
    emu.call_address(fn_gl_int, &[0x9999, p_int]).unwrap();
    let mut ib = [0u8; 4];
    emu.uc().mem_read(p_int, &mut ib).unwrap();
    assert_eq!(i32::from_le_bytes(ib), 0x1234_5678);
    emu.call_address(fn_gl_int, &[0x821B, p_int]).unwrap();
    emu.uc().mem_read(p_int, &mut ib).unwrap();
    assert_eq!(i32::from_le_bytes(ib), 3);

    // 快照回滚后必须清空 egl_str_cache（防 UAF），重新调用 glGetString 返回完好字符串；切换设备画像后反映新 GPU
    emu.restore_snapshot(&snap_before_gl).unwrap();
    let gl_renderer_after = emu.call_address(fn_gl_str, &[0x1F01]).unwrap();
    assert_eq!(read_cstr(&emu, gl_renderer_after), "Adreno (TM) 750");
    emu.apply_device_profile(DeviceProfile::pixel_8_pro());
    let gl_renderer_pixel = emu.call_address(fn_gl_str, &[0x1F01]).unwrap();
    assert_eq!(read_cstr(&emu, gl_renderer_pixel), "Mali-G715");

    // 4. getauxval 默认返回 0，AT_UID 返回 uid，set_auxv 可按需覆写
    assert_eq!(emu.call_address(fn_getauxval, &[16]).unwrap(), 0);
    assert_eq!(
        emu.call_address(fn_getauxval, &[11]).unwrap(),
        u64::from(emu.vfs().uid)
    );
    emu.vfs_mut().set_auxv(16, 0x00FF_1234);
    assert_eq!(emu.call_address(fn_getauxval, &[16]).unwrap(), 0x00FF_1234);

    // 5. .rtape v2 往返持久化 auxv_overrides 与 popen_outputs
    let tape_path = std::env::temp_dir().join(format!("runidbg_v2_tape_{}.rtape", std::process::id()));
    let _ = std::fs::remove_file(&tape_path);
    emu.save_tape(&tape_path, "v2_check").unwrap();
    let (restored, _info) = AndroidEmulator::from_tape(
        &tape_path,
        runidbg_arm64_emu_tracer::backend::BackendKind::Unicorn,
    )
    .unwrap();
    assert_eq!(restored.vfs().get_auxv(16), Some(0x00FF_1234));
    assert_eq!(
        restored.vfs().get_popen_output("uname -m"),
        Some(b"aarch64\n".as_slice())
    );
    let _ = std::fs::remove_file(&tape_path);
}

#[cfg(feature = "js")]
#[test]
fn js_mem_u8_u16_vfs_auxv_popen_and_hook_error() {
    use runidbg_arm64_emu_tracer::script::JsRunner;

    let script = r#"
        const emu = Emu.create({ packageName: "com.example.p2" });
        const buf = emu.mem.alloc(64);
        emu.mem.writeU8(buf, 0xAB);
        emu.mem.writeU16(buf + 2, 0xBEEF);
        if (emu.mem.readU8(buf) !== 0xAB) {
            throw new Error("readU8 mismatch: " + emu.mem.readU8(buf));
        }
        if (emu.mem.readU16(buf + 2) !== 0xBEEF) {
            throw new Error("readU16 mismatch: " + emu.mem.readU16(buf + 2));
        }
        // BigInt 地址/值与非法值拒绝
        emu.mem.writeU8(BigInt(buf + 4), 0xCDn);
        if (emu.mem.readU8(BigInt(buf + 4)) !== 0xCD) {
            throw new Error("BigInt readU8 mismatch");
        }
        let threwNaN = false;
        try { emu.mem.writeU8(buf, NaN); } catch (e) { threwNaN = true; }
        if (!threwNaN) throw new Error("writeU8(NaN) should throw");

        // vfs.setAuxv & vfs.setPopenOutput（验证 JS 桥接调用与参数类型校验）
        emu.vfs.setAuxv(16, 0x11223344);
        emu.vfs.setAuxv(26, 0x55667788n);
        emu.vfs.setPopenOutput("id -u", "10123\n");
        emu.vfs.setPopenOutput("raw", new Uint8Array([1, 2, 3]));

        // replace hook 抛 Error 与非 Error 对象时都不应崩溃，且应安全提取异常信息
        const code = 0xdead1300;
        emu.mem.patchAsm(code, "mov x0, #42; ret");
        emu.hook.replace(code, () => {
            throw new Error("intentional_p2_hook_error");
        });
        emu.call(code);
        const code2 = 0xdead1340;
        emu.mem.patchAsm(code2, "mov x0, #7; ret");
        emu.hook.replace(code2, () => {
            throw { code: 403, msg: "plain_obj_throw" };
        });
        emu.call(code2);
    "#;
    JsRunner::run_source_with_args(script, &[]).expect("JS P2 test failed");
}
